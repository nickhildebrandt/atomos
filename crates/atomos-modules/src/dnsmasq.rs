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
//!   `bind-dynamic` with one `interface=`: a DHCP server answering on
//!   somebody else's uplink is a fault that affects *their* network and is
//!   invisible from ours (master prompt section 11). Dynamic rather than
//!   `bind-interfaces`, which binds once at start and refuses an interface
//!   that is not there yet: a socket gets its network's name from
//!   `systemd-udevd` when its driver loads, which can be after dnsmasq starts,
//!   and a boot test found exactly that -- `unknown interface private`.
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
    /// Its fully qualified name, when the instance has a domain: answered the
    /// same way, or `/etc/hosts` answers it with the loopback address it has
    /// there -- which, to a client, is the client.
    pub full_name: Option<String>,
    /// The sites this network may reach, by the names Caddy serves them as:
    /// answered as this machine's address here (Q-161).
    pub sites: Vec<String>,
    /// The first and last address handed out, if this network has a pool.
    pub pool: Option<(String, String)>,
    /// The domain names on this network live under, if it has one.
    pub domain: Option<String>,
    /// The instance's domain, which the sites -- and the project's machines
    /// by their whole names -- are named under, where it has one.
    pub instance: Option<String>,
    /// The `WireGuard` tunnel beside the network's wire, where an access
    /// joins it (Q-132): its peers are the network's clients and ask the same
    /// resolver, over an interface that hands out no address.
    pub tunnel: Option<String>,
    /// Clients whose address was written down, by hardware address.
    ///
    /// A configuration that names a client's address in a firewall rule and
    /// lets DHCP hand that address to somebody else has written a rule that
    /// protects a machine it did not mean. So an address that was written down
    /// is an address that is kept for the machine it was written for.
    pub reserved: Vec<Reservation>,
    /// The other machines of the project on it, answered by their names and
    /// their sites' (round 15).
    pub neighbours: Vec<Neighbour>,
}

/// Another machine of the project on a served network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbour {
    /// Its host name.
    pub name: String,
    /// Its address there; none where it takes one by DHCP, whose lease
    /// answers its name.
    pub address: Option<String>,
    /// The sites it serves to the network, by name under the domain.
    pub sites: Vec<String>,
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

/// What dnsmasq can live with (Q-091): it answers strangers on every network
/// this machine serves, starts as root, and has had holes a packet could
/// reach. Debian's unit hardens nothing -- `systemd-analyze security` scores it
/// 9.4 -- so the baseline is laid over it, and what it keeps is what it does:
/// it binds port 53 and 67 as root, keeps what it needs to answer DHCP, and
/// becomes its own user.
pub(crate) const HARDENED: systemd::Daemon<'static> = systemd::Daemon {
    unit: UNIT,
    because: &[
        "dnsmasq answers DNS and DHCP to every client of every network this machine serves.",
        "It binds ports 53 and 67 as root, then becomes the dnsmasq user and keeps only what",
        "answering needs: CAP_NET_ADMIN to tell the kernel where a DHCP client is,",
        "CAP_NET_RAW to ask whether an address is free before it hands it out. Its helper",
        "makes /run/dnsmasq and gives it to that user; leases are kept in /var/lib/misc,",
        "and the time DNSSEC's checks wait for in a directory of that user's own.",
    ],
    // Netlink as well: it follows interfaces coming and going, which is how
    // one dnsmasq serves a network whose socket gets its name after it started.
    families: &["AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK"],
    capabilities: &[
        systemd::Capability::BindPrivilegedPort,
        systemd::Capability::ManageNetwork,
        systemd::Capability::RawSocket,
        systemd::Capability::SwitchUser,
        systemd::Capability::ChangeOwner,
    ],
    writes: &["/var/lib/misc", TIMESTAMPS],
    runtime: Some("dnsmasq"),
    state: None,
    devices: &[],
    system_calls: &[],
    lifted: &[],
};

/// Where this machine asks about names it does not serve.
///
/// One file for the whole machine rather than one per network: what a
/// resolver forwards to is a property of the machine, and two networks served
/// by one dnsmasq do not get to disagree about it (§11c).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    /// The resolvers, in the order they are asked.
    pub resolvers: Vec<String>,
    /// Whether an answer naming an address of a private network is refused:
    /// where every resolver is on the internet, which never answers with one
    /// honestly (`atomos_config::schema::Dns::asks_only_the_internet`).
    pub refuse_rebinding: bool,
    /// Whether every answer's signatures are checked before it is passed on:
    /// unless `dns.dnssec: false` says otherwise (Q-151).
    pub validate: bool,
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
    systemd::harden(build.image, &HARDENED)?;

    let mut contents = String::new();

    // First, and the reason the rest is worth writing: without it dnsmasq adds
    // whatever /etc/resolv.conf says to the list, and on a machine with a DHCP
    // uplink that is a resolver nobody chose.
    let _ = writeln!(contents, "no-resolv");
    for resolver in &upstream.resolvers {
        let _ = writeln!(contents, "server={resolver}");
    }
    if upstream.resolvers.is_empty() {
        let _ = writeln!(
            contents,
            "# No way out, and so no resolver to ask (Q-268): a name this machine\n\
             # does not serve is refused at once rather than waited for."
        );
    }
    // Asked in order rather than at random, so that "the first one" means
    // something and a slow second resolver is a fallback rather than half the
    // queries.
    if !upstream.resolvers.is_empty() {
        let _ = writeln!(contents, "strict-order");
    }
    // Cut to atomos (§12e, the module's page). A cache that holds what a
    // network asks in a day, not the 150 names that are Debian's default: a
    // name asked again is answered here, without a round trip to the world,
    // for about a megabyte (measurement 0039).
    let _ = writeln!(contents, "cache-size=10000");
    // EDNS answers no larger than what crosses any network unfragmented, as
    // DNS Flag Day 2020 settled: a fragment lost or filtered is an answer
    // that never arrives.
    let _ = writeln!(contents, "edns-packet-max=1232");
    if upstream.resolvers.is_empty() {
        // Nothing answers from elsewhere, so nothing is to be refused.
    } else if upstream.refuse_rebinding {
        // An answer from the internet that names an address of a private
        // network is how a page in a browser here is pointed at something
        // behind the firewall: refused. The loopback is allowed, which some
        // names honestly answer with.
        let _ = writeln!(contents, "stop-dns-rebind");
        let _ = writeln!(contents, "rebind-localhost-ok");
    } else {
        let _ = writeln!(
            contents,
            "# A resolver of a network of its own answers with that network's\n\
             # addresses, so answers naming a private address are not refused."
        );
    }

    systemfile::install(
        build.image,
        &SystemFile {
            path: format!("{DIRECTORY}/00-upstream.conf"),
            contents,
            because: if upstream.resolvers.is_empty() {
                "a machine with no way out asks nobody (Q-268)".to_owned()
            } else {
                "dns.upstream, which is the operator's decision".to_owned()
            },
        },
    )?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: "/etc/tmpfiles.d/atomos-dnsmasq.conf".to_owned(),
            contents: format!("d {TIMESTAMPS} 0755 dnsmasq nogroup -\n"),
            because: "a directory dnsmasq can write once it is its own user, for the time its \
                      DNSSEC checks wait for (Q-151)"
                .to_owned(),
        },
    )?;
    // Off, the file says so: no line at all would be a question about
    // whether anything was decided.
    let (contents, because) = if upstream.validate {
        (
            VALIDATING,
            "every answer checked against the root's keys before it is passed on (Q-151)",
        )
    } else {
        (
            "# DNSSEC is off, as the configuration says: answers are passed on unchecked.\n",
            "dns.dnssec, which turns the checking of every answer off and warns (Q-151)",
        )
    };
    systemfile::install(
        build.image,
        &SystemFile {
            path: format!("{DIRECTORY}/02-validating.conf"),
            contents: contents.to_owned(),
            because: because.to_owned(),
        },
    )
}

/// What the resolver checks before it passes an answer on (Q-151, Q-191):
/// the signatures, against the root's keys as Debian's dnsmasq ships them --
/// so that a forged answer is refused for the machine and for every client
/// it serves, whether or not they check themselves.
const VALIDATING: &str = "\
dnssec
conf-file=/usr/share/dnsmasq-base/trust-anchors.conf
# An answer without a signature, where the zone above it says it is signed,
# is refused as well: dnsmasq's own default, written out (Q-234).
dnssec-check-unsigned
# Signatures' times are checked once the clock is past this file's time, which
# dnsmasq makes with 2015's and moves on as the clock does: a machine without a
# clock of its own resolves the names it needs to set it. In a directory made
# at boot for its own user, which it is when it makes the file -- the one its
# unit makes is root's.
dnssec-timestamp=/run/dnsmasq-dnssec/timestamp
";

/// Where dnsmasq keeps the time its DNSSEC checks wait for.
const TIMESTAMPS: &str = "/run/dnsmasq-dnssec";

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
    // afterwards: what a server is not on, it cannot answer on -- and bound
    // when it appears, which may be after dnsmasq starts.
    let _ = writeln!(contents, "interface={}", served.network);
    // The peers beside the wire ask here too; their addresses are written
    // in their files, and nothing on the tunnel is handed one.
    if let Some(tunnel) = &served.tunnel {
        let _ = writeln!(contents, "interface={tunnel}");
        let _ = writeln!(contents, "no-dhcp-interface={tunnel}");
    }
    let _ = writeln!(contents, "bind-dynamic");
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
    if let Some(full) = &served.full_name {
        let _ = writeln!(contents, "interface-name={full},{}", served.network);
    }
    // And each site it may reach, which Caddy serves on this machine.
    for site in &served.sites {
        let _ = writeln!(contents, "interface-name={site},{}", served.network);
    }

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

    // The project's other machines here: by their names, and their sites
    // under the instance's domain, as the address each has here -- or, for
    // one that takes its address by DHCP, as the name its lease answers.
    for neighbour in &served.neighbours {
        let mut names = vec![neighbour.name.clone()];
        if let Some(instance) = &served.instance {
            names.push(format!("{}.{instance}", neighbour.name));
            names.extend(
                neighbour
                    .sites
                    .iter()
                    .map(|site| format!("{site}.{instance}")),
            );
        }
        if let Some(address) = &neighbour.address {
            let _ = writeln!(contents, "host-record={},{address}", names.join(","));
        } else {
            let leased = served.domain.as_ref().map_or_else(
                || neighbour.name.clone(),
                |domain| format!("{}.{domain}", neighbour.name),
            );
            for name in names
                .iter()
                .filter(|name| **name != leased && **name != neighbour.name)
            {
                let _ = writeln!(contents, "cname={name},{leased}");
            }
        }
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
