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
//! ## Where a query nobody here can answer goes
//!
//! The operator says, in the `dns` block, and this module writes exactly that
//! and **nothing else**: `no-resolv`, so that whatever `/etc/resolv.conf`
//! happens to say — which on a machine with a DHCP uplink is a resolver
//! somebody else chose — is not added to the list.
//!
//! Two resolvers, because one is a single point of failure that takes every
//! name with it, and the failure looks like the internet being broken rather
//! than like a resolver being down. The check step refuses a list with one in
//! it; this module writes what the list says and does not second-guess it.
//!
//! [§5a]: ../../../CONTRIBUTING.md

use std::fmt::Write as _;

use atomos_config::Config;
use atomos_modulekit::{Build, Error, Generated, Module, Step};

use crate::apt::{self, Request};
use crate::systemd;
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
    /// The network itself, `192.168.10.0/24`: which clients a domain is
    /// given to.
    pub subnet: String,
    /// This machine's name, which clients on this network resolve to the
    /// address it has here.
    pub host: String,
    /// The first and last address handed out, if this network has a pool.
    pub pool: Option<(String, String)>,
    /// The domain names on this network live under, if it has one.
    pub domain: Option<String>,
    /// Clients whose address was written down, by hardware address.
    ///
    /// A configuration that names a client's address in a firewall rule and
    /// lets DHCP hand that address to somebody else has written a rule that
    /// protects a machine it did not mean. So an address that was written down
    /// is an address that is kept for the machine it was written for.
    pub reserved: Vec<Reservation>,
}

/// One client that always gets the same address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    /// The hardware address, which is how the client is recognised.
    pub mac: String,
    /// The address it is given.
    pub address: String,
}

/// What the package is called, and what reads these files.
const PACKAGE: &str = "dnsmasq";

/// And what asks, by hand, when somebody needs to know why a name does not
/// resolve.
///
/// The derived expectations ask with `dig` — whether a resolver answers is a
/// question only a query can settle (§7) — so the tool that asks is part of what
/// a machine with a resolver has. It is also the first thing anybody reaches for
/// at three in the morning, which is the argument the manual pages won.
const CLIENT: &str = "bind9-dnsutils";

/// All [`ask`] installs: the resolver and what asks it.
pub(crate) const PACKAGES: &[&str] = &[PACKAGE, CLIENT];

/// Its unit.
const UNIT: &str = "dnsmasq.service";

/// Where this machine asks about names it does not serve.
///
/// One file for the whole machine rather than one per network: what a
/// resolver forwards to is a property of the machine, and two networks served
/// by one dnsmasq do not get to disagree about it (§11c).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    /// The resolvers, in the order they are asked.
    pub resolvers: Vec<String>,
}

/// Write down where queries go that this machine cannot answer.
///
/// # Errors
///
/// [`Error::Tree`] naming the file.
pub fn ask(build: &mut Build<'_>, upstream: &Upstream) -> Result<(), Error> {
    // The resolver itself, which is in nobody's packages list: a machine that
    // serves a network needs one whether or not anybody wrote it down, and a
    // configuration file for a program that is not there is a file nothing
    // reads (§5a).
    apt::install(
        build,
        &Request {
            packages: PACKAGES.iter().map(|name| (*name).to_owned()).collect(),
        },
    )?;
    systemd::enable(build.image, UNIT, "multi-user.target")?;

    let mut contents = String::new();

    // First, and the reason the rest is worth writing: without it dnsmasq adds
    // whatever /etc/resolv.conf says to the list, and on a machine with a DHCP
    // uplink that is a resolver nobody chose.
    let _ = writeln!(contents, "no-resolv");
    for resolver in &upstream.resolvers {
        let _ = writeln!(contents, "server={resolver}");
    }
    // Asked in order rather than at random, so that "the first one" means
    // something and a slow second resolver is a fallback rather than half the
    // queries.
    let _ = writeln!(contents, "strict-order");

    systemfile::install(
        build.image,
        &SystemFile {
            path: format!("{DIRECTORY}/00-upstream.conf"),
            contents,
            because: "dns.upstream, which is the operator's decision".to_owned(),
        },
    )
}

/// Answer on the loopback as well, for the machine's own sake.
///
/// A machine that serves a network runs the resolver, and the one machine that
/// should not have to ask somebody else's is that one: its dnsmasq knows the
/// names of the networks it serves and the upstream knows none of them. So it
/// listens on `127.0.0.1` too, and [`crate::networks`] writes the file that
/// points at it ([Q-053](../../../docs/QUESTIONS.md)).
///
/// DHCP is switched off on the loopback by name. `interface=lo` would otherwise
/// offer addresses to a device that has one and cannot use another, and a DHCP
/// server listening where no client is is a server somebody has to explain.
///
/// # Errors
///
/// [`Error::Tree`] naming the file.
pub fn answer_on_the_loopback(build: &mut Build<'_>) -> Result<(), Error> {
    systemfile::install(
        build.image,
        &SystemFile {
            path: format!("{DIRECTORY}/01-the-machine-itself.conf"),
            contents: "\
# This machine serves a network, so it runs the resolver -- and it asks it, on
# the loopback. /etc/resolv.conf says so, and the firewall's baseline accepts
# what the machine sends itself.
interface=lo
# But no DHCP there: a server offering addresses on the loopback is a server
# somebody has to explain.
no-dhcp-interface=lo
# A name with an address on several networks is answered with the address on
# the network the question came from. /etc/hosts gives this machine's own name
# as 127.0.1.1, which is right for the machine and wrong for anybody asking it.
localise-queries
"
            .to_owned(),
            because: "the machine's own name resolution (Q-053)".to_owned(),
        },
    )
}

/// The file a served network's configuration is, which the step that serves
/// it declares it writes (Q-106).
#[must_use]
pub fn served_file(network: &str) -> String {
    format!("{DIRECTORY}/10-{network}.conf")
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
    // This machine's own name, as the address it has here -- rather than the
    // loopback address /etc/hosts gives it, which on a client is the client.
    let _ = writeln!(
        contents,
        "interface-name={},{}",
        served.host, served.network
    );

    if let Some((first, last)) = &served.pool {
        // Every file here is one dnsmasq configuration, so what a client is
        // told is tagged with the network it came from: untagged, the second
        // network's router would be refused as a duplicate and its clients
        // told to route through the first.
        let tag = &served.network;
        let _ = writeln!(contents, "dhcp-range=set:{tag},{first},{last},{LEASE}");
        let _ = writeln!(
            contents,
            "dhcp-option=tag:{tag},option:router,{}",
            served.address
        );
        let _ = writeln!(
            contents,
            "dhcp-option=tag:{tag},option:dns-server,{}",
            served.address
        );
        // Where there is DHCP there is time, and nothing in the configuration
        // asked for it.
        let _ = writeln!(
            contents,
            "dhcp-option=tag:{tag},option:ntp-server,{}",
            served.address
        );
        let _ = writeln!(contents, "dhcp-authoritative");
    }

    for reservation in &served.reserved {
        let _ = writeln!(
            contents,
            "dhcp-host={},{}",
            reservation.mac, reservation.address
        );
    }

    if let Some(domain) = &served.domain {
        // Given to this network's clients, not to every client: unbound, one
        // network's domain would be every network's.
        let _ = writeln!(contents, "domain={domain},{}", served.subnet);
        let _ = writeln!(
            contents,
            "interface-name={}.{domain},{}",
            served.host, served.network
        );
        // Authoritative: a name under our own domain is ours to answer, and a
        // query that leaves for one is a name somebody else gets to see.
        let _ = writeln!(contents, "local=/{domain}/");
        let _ = writeln!(contents, "expand-hosts");
    }

    systemfile::install(
        build.image,
        &SystemFile {
            path: served_file(&served.network),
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

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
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
                "a step arrived -- {:?} -- and this module contributes none. A served network is \
                 asked for through `dnsmasq::serve`, by the module that knows which networks \
                 there are",
                step.summary
            ),
        })
    }
}
