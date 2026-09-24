// SPDX-License-Identifier: Apache-2.0

//! `dnsmasq` — the one place a network we run is served.
//!
//! A base module [§5a]: DHCP and DNS for a network this machine *provides*,
//! written as one file per network. Every module that wants a network served —
//! the network block today, a guest network or a VPN tomorrow — goes through
//! here, so that what a served network gets is decided once.
//!
//! ## What this module decides, and no caller can
//!
//! - **A server binds to the interface it serves, and to no other.**
//!   `bind-interfaces` with one `interface=`: a DHCP server answering on
//!   somebody else's uplink is a fault that affects *their* network and is
//!   invisible from ours (master prompt section 11).
//! - **A lease is twelve hours.** Long enough that a laptop keeps its address
//!   across a lunch break, short enough that a renumbering is over within a
//!   working day. Not a field: there is no answer a person would look up.
//! - **Where there is DHCP there is time.** A served network is told where its
//!   clock comes from, through the option the protocol already has, because a
//!   network of machines with different ideas of the time is a network where
//!   every certificate and every log is arguable.
//! - **The names we serve are ours.** A network with a subdomain gets it as an
//!   authoritative local domain, so a query for something under it is answered
//!   here rather than asked of the internet — which is both faster and one
//!   fewer place our names are visible.
//!
//! ## What is not here yet
//!
//! **Where a query nobody here can answer goes.** dnsmasq needs an upstream,
//! and which one is a question with more than one defensible answer — the
//! resolver a consumer network handed us, a fixed pair, or the machine's own
//! stub. It is [Q-035](../../../docs/QUESTIONS.md) and the module writes no
//! line about it rather than one somebody would have to undo.
//!
//! [§5a]: ../../../CONTRIBUTING.md

use std::fmt::Write as _;

use atomos_config::Config;
use atomos_modulekit::{Build, Error, Module, Step};

use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "dnsmasq";

/// Where a served network's file goes. dnsmasq reads the whole directory.
const DIRECTORY: &str = "/etc/dnsmasq.d";

/// How long a lease lasts.
const LEASE: &str = "12h";

/// A network this machine serves.
///
/// The rich face (§5b): everything dnsmasq can be told about one network,
/// minus everything this module has already decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Served {
    /// The logical name, which is also the interface name once the hardware is
    /// assigned ([Q-034](../../../docs/QUESTIONS.md)).
    pub network: String,
    /// This machine's address on it, which is what clients are told to use as
    /// their router, their resolver and their clock.
    pub address: String,
    /// The first and last address handed out, if this network has a pool.
    pub pool: Option<(String, String)>,
    /// The domain names on this network live under, if it has one.
    pub domain: Option<String>,
}

/// Serve a network.
///
/// The interface other modules call (§5a).
///
/// # Errors
///
/// [`Error::Tree`] naming the file.
pub fn serve(build: &mut Build<'_>, served: &Served) -> Result<(), Error> {
    let mut contents = String::new();

    // One interface, bound rather than listened to on everything and filtered
    // afterwards: what a server is not on, it cannot answer on.
    let _ = writeln!(contents, "interface={}", served.network);
    let _ = writeln!(contents, "bind-interfaces");
    // A query for a name that is not a name -- somebody's search domain, a
    // typo -- is answered here rather than sent out to be logged by somebody
    // else.
    let _ = writeln!(contents, "domain-needed");
    let _ = writeln!(contents, "bogus-priv");

    if let Some((first, last)) = &served.pool {
        let _ = writeln!(contents, "dhcp-range={first},{last},{LEASE}");
        let _ = writeln!(contents, "dhcp-option=option:router,{}", served.address);
        let _ = writeln!(contents, "dhcp-option=option:dns-server,{}", served.address);
        // Where there is DHCP there is time, and nothing in the configuration
        // asked for it.
        let _ = writeln!(contents, "dhcp-option=option:ntp-server,{}", served.address);
        let _ = writeln!(contents, "dhcp-authoritative");
    }

    if let Some(domain) = &served.domain {
        let _ = writeln!(contents, "domain={domain}");
        // Authoritative: a name under our own domain is ours to answer, and a
        // query that leaves for one is a name somebody else gets to see.
        let _ = writeln!(contents, "local=/{domain}/");
        let _ = writeln!(contents, "expand-hosts");
    }

    systemfile::install(
        build.image,
        &SystemFile {
            path: format!("{DIRECTORY}/10-{}.conf", served.network),
            contents,
            because: format!("networks.{}, which this machine serves", served.network),
        },
    )
}

/// The module itself, for the registry.
///
/// It contributes no steps: the `networks` block says which networks exist and
/// what this machine is on them, and that module calls this one (§5a).
#[derive(Debug)]
pub struct Dnsmasq;

impl Module for Dnsmasq {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u32 {
        1
    }

    fn after(&self) -> &'static [&'static str] {
        &[systemfile::ID]
    }

    fn steps(&self, _: &Config) -> Result<Vec<Step>, Error> {
        Ok(Vec::new())
    }

    fn run(&self, step: &Step, _: &mut Build<'_>) -> Result<(), Error> {
        Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "a step arrived -- {:?} -- and this module contributes none. A served network is \
                 asked for through `dnsmasq::serve`, by the module that knows which networks \
                 there are",
                step.summary
            ),
        })
    }
}
