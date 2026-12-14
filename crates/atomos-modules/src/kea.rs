// SPDX-License-Identifier: Apache-2.0

//! `kea` — the addresses every network this machine runs hands out.
//!
//! A base module [§5a]: DHCP for a network this machine *provides* and gives
//! a pool, by ISC's Kea ([decision 0047], which put Kea where dnsmasq was),
//! written as one file for the machine and one per network. Every module that
//! wants a network's addresses handed out -- the network block today -- goes
//! through here, so that what a client is told is decided once.
//!
//! ## What this module decides, and no caller can
//!
//! - **A server answers on the interfaces it serves, and on no other.** Kea
//!   is given the served networks' interfaces by name and opens nothing else:
//!   a DHCP server answering on somebody else's uplink breaks *their*
//!   network, and nothing on ours would show it. Kea refuses to start where a
//!   named interface is not there, so it starts once every one is -- at boot,
//!   or when the last appears -- and a machine whose networks are not bound
//!   yet hands out nothing rather than failing (Q-034).
//! - **A lease is twelve hours.** Long enough that a laptop keeps its address
//!   across a lunch break, short enough that a renumbering is over within a
//!   working day. Not a field: there is no answer a person would look up.
//! - **Where there is DHCP there is time.** A client is told its clock is
//!   this machine, as it is told its router and its resolver are.
//! - **A lease's name is answered, and Kea tells nobody.** The name a client
//!   asks for, qualified with its network's own subdomain -- the one it
//!   declares, or its name, never the instance's domain itself, where it
//!   could shadow a public name -- is answered by the
//!   resolver while its lease lasts ([`PROGRAM`]): read from Kea's own file
//!   of leases by a service of its own, which holds it to what a client may
//!   be called. Kea reaches nothing of the resolver's, and the resolver
//!   reads nothing Kea writes (decision 0076).
//! - **Nobody's name is taken.** A client is never given a name no client
//!   is ([`NEVER_GIVEN`]), a name the network publishes, or the name of a
//!   machine of the project but by that machine's hardware address -- by
//!   none, where the configuration does not know it; and a name another
//!   lease holds stays that lease's while it lasts. Each refusal is said in
//!   the journal once, with the hardware address that asked.
//! - **A server follows an interface made again.** Kea's socket is bound to
//!   the interface it found at its start; a bond or a VLAN NetworkManager
//!   takes down and makes again is another one, so Kea is restarted when an
//!   interface it serves appears while it runs.
//!
//! [§5a]: ../../../CONTRIBUTING.md
//! [decision 0047]: ../../../docs/decisions/0047-k3s-and-the-cluster-stack.md

use std::fmt::Write as _;

use atomos_config::expectations::{NEVER_GIVEN, lease_names_file};
use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemd;
use crate::systemfile::{self, SystemFile};
use crate::unbound;

/// The name the configuration and the build log use.
pub const ID: &str = "kea";

/// The configuration Kea reads: this module's, whole. Kea reads one file and
/// nothing beside it, and Debian's names example networks -- so the file is
/// configuration, and §12a makes it ours to rewrite.
pub const CONFIGURATION: &str = "/etc/kea/kea-dhcp4.conf";

/// Where a served network's part of it goes, which the configuration
/// includes by name.
pub const SUBNETS: &str = "/etc/kea/subnets";

/// Where what a network's leases may be named is kept, a file per network:
/// the network, the domain its leases are named under, the labels never
/// given there, the names the network publishes already, and the names of
/// the project's other machines that take their address there by DHCP --
/// each bound to its hardware address, and the names it is answered by
/// besides (round 15). Root's, read by [`PROGRAM`].
pub const NAMES: &str = atomos_config::expectations::LEASE_NAMES;

/// The program that tells the resolver the names of the leases.
pub const PROGRAM: &str = "/usr/lib/atomos/lease-names";

/// Its service, which runs it as a user of its own.
pub const NAMING: &str = atomos_config::expectations::NAMING;

/// How often, in seconds, it tells Unbound the names again although Kea
/// wrote nothing: the longest a reload of Unbound's leaves a lease unnamed.
pub const RETOLD: u32 = 10;

/// Kea's leases, where Debian's Kea keeps them: its lease file, in its state
/// directory, which [`PROGRAM`] reads.
pub const LEASES: &str = "/var/lib/kea/kea-leases4.csv";

/// The rule that restarts Kea when an interface it serves is made again.
pub const FOLLOWING: &str = "/etc/udev/rules.d/90-atomos-kea.rules";

/// How long a lease lasts, in seconds: twelve hours.
pub const LEASE: u32 = 12 * 60 * 60;

/// What the package is called, and what reads these files.
pub(crate) const PACKAGES: &[&str] = &["kea-dhcp4-server"];

/// Its unit.
pub(crate) const UNIT: &str = "kea-dhcp4-server.service";

/// What Kea can live with (Q-091): it answers strangers on every network this
/// machine hands addresses out on. Debian's unit starts it as its own user
/// with the two capabilities it needs, and confines nothing else; the
/// baseline is laid over it.
pub(crate) const HARDENED: systemd::Daemon<'static> = systemd::Daemon {
    unit: UNIT,
    because: &[
        "Kea hands addresses out to every client of every network this machine serves.",
        "It runs as _kea, as Debian's unit starts it, keeping port 67 and the raw socket a",
        "DHCP server answers a client with no address on; packet sockets, and netlink to",
        "find the interfaces it serves. It writes its leases in its state directory and",
        "nothing else: what they are named is read from there by another service.",
        "Its configuration directory is root's and its group's alone (0750), as its",
        "package makes it, and what it writes is readable by its group, which",
        "atomos-lease-names reads its leases as a member of, and nobody else (0027).",
    ],
    families: &["AF_UNIX", "AF_INET", "AF_PACKET", "AF_NETLINK"],
    capabilities: &[
        systemd::Capability::BindPrivilegedPort,
        systemd::Capability::RawSocket,
    ],
    writes: &[],
    runtime: None,
    state: None,
    // As Debian's package makes /etc/kea; its unit says systemd's 0755.
    configuration_mode: Some(0o750),
    // Under the baseline's 0077 Kea writes its lease file 0600, and
    // atomos-lease-names, which reads it as a member of _kea, is refused
    // (stage 3, 2026-12-14): read by its group, and by nobody else, whether
    // or not its state directory (0750, Debian's unit) keeps them out too.
    umask: Some(0o027),
    devices: &[],
    system_calls: &[],
    lifted: &[],
};

/// The file a served network's part is, which the step that serves it
/// declares it writes (Q-106).
#[must_use]
pub fn subnet_file(network: &str) -> String {
    format!("{SUBNETS}/{network}.json")
}

/// Hand addresses out on `networks`, the served networks with a pool, in the
/// order the configuration names them.
///
/// # Errors
///
/// [`Error::Tree`] naming the file, and what [`apt::install`] says when the
/// package cannot be installed -- in which case nothing is written.
pub fn hand_out(build: &mut Build<'_>, networks: &[String]) -> Result<(), Error> {
    if let Some(network) = networks.iter().find(|network| !interface_name(network)) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "{network:?} is not an interface's name, which the check step refuses before a \
                 build"
            ),
        });
    }
    apt::install(build, &Request::of(PACKAGES)?)?;
    systemd::enable(build.image, UNIT, "multi-user.target")?;
    // The addresses of the networks the machine serves (Q-383): skipped,
    // not failed, where an interface is not there, by its conditions.
    systemd::boot_critical(build.image, UNIT)?;
    systemd::harden(build.image, &HARDENED)?;

    // Kea refuses a configuration naming an interface that is not there, so
    // it is started once all of them are: skipped, not failed, while one is
    // missing, and started as the last appears.
    let present: Vec<String> = networks
        .iter()
        .map(|network| format!("/sys/class/net/{network}"))
        .collect();
    let asked: Vec<(&str, &str)> = present
        .iter()
        .map(|path| ("ConditionPathExists", path.as_str()))
        .collect();
    systemd::condition(
        build.image,
        &systemd::Conditions {
            unit: UNIT,
            because: &[
                "Kea refuses to start where an interface it is to serve is not there: it",
                "starts once every one is, at boot or when the last appears.",
            ],
            asked: &asked,
        },
    )?;
    for network in networks {
        systemd::enable(build.image, UNIT, &device(network))?;
    }
    systemfile::install(
        build.image,
        &SystemFile {
            path: FOLLOWING.to_owned(),
            contents: following(networks),
            because: "Kea follows an interface it serves that is made again".to_owned(),
        },
    )?;
    build
        .image
        .write(PROGRAM, program().as_bytes(), 0o755)
        .map_err(|error| Error::tree(ID, format!("writing {PROGRAM}"), error))?;
    systemd::install(build.image, &naming())?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: CONFIGURATION.to_owned(),
            contents: configuration(networks),
            because: "networks.dhcp, on every network this machine serves with a pool".to_owned(),
        },
    )
}

/// The service that tells the resolver the names of the leases: as a user
/// of its own, in Kea's group to read its leases and in Unbound's to reach
/// its control socket, and nothing else -- no network, no address family but
/// the local one and netlink, over which `unbound-control` lists the
/// machine's addresses (`getifaddrs`) to resolve the `control-interface:` of
/// Unbound's configuration, and refuses to run where it cannot; nothing
/// written but what it told the resolver. Bound to
/// the resolver, which forgets every name it was told when it stops: started
/// with it, and stopped with it, to tell it every name again. What a reload
/// makes it forget it is told again within [`RETOLD`] seconds.
fn naming() -> systemd::Service {
    systemd::Service {
        start: vec![PROGRAM.to_owned()],
        network: systemd::Network::Unix,
        netlink: true,
        groups: vec!["_kea".to_owned(), "unbound".to_owned()],
        directories: systemd::Directories {
            state: vec![NAMING.to_owned()],
            ..systemd::Directories::default()
        },
        limits: systemd::Limits {
            memory: Some("64M".to_owned()),
            tasks: Some(16),
            ..systemd::Limits::default()
        },
        after: vec![unbound::UNIT.to_owned()],
        bound_to: vec![unbound::UNIT.to_owned()],
        wanted_by: vec![unbound::UNIT.to_owned()],
        ..systemd::Service::new(
            NAMING,
            "Tell the resolver the names of the addresses DHCP hands out",
        )
    }
}

/// The rule that restarts Kea when an interface it serves appears while it
/// runs: its packet socket is bound to the interface it found at its start,
/// which one made again is not -- measured, Kea answers nobody on it until
/// it is started again. Matched by the name udev gives it, which a renamed
/// one has once the rule that renames it has run, and by its kernel's,
/// which one NetworkManager makes has from the start; restarted once either
/// way, as restarts asked at once are one.
fn following(networks: &[String]) -> String {
    let mut out = String::new();
    for network in networks {
        for key in ["NAME", "KERNEL"] {
            let _ = writeln!(
                out,
                "ACTION==\"add\", SUBSYSTEM==\"net\", {key}==\"{network}\", \
                 RUN+=\"/usr/bin/systemctl --no-block try-restart {UNIT}\""
            );
        }
    }
    out
}

/// Whether `name` is an interface's name Kea, a unit's condition and a
/// device's unit can all say as it is: what the check step lets a network be
/// called.
fn interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The unit systemd has for the network device `network`, its name escaped
/// as systemd escapes a path's: a `-` is `\x2d`.
#[must_use]
pub fn device(network: &str) -> String {
    format!(
        "sys-subsystem-net-devices-{}.device",
        network.replace('-', "\\x2d")
    )
}

/// Kea's configuration: the machine's half, each network's included from
/// [`SUBNETS`].
fn configuration(networks: &[String]) -> String {
    let interfaces: Vec<String> = networks
        .iter()
        .map(|network| format!("            \"{network}\""))
        .collect();
    let subnets: Vec<String> = networks
        .iter()
        .map(|network| format!("        <?include \"{}\"?>", subnet_file(network)))
        .collect();
    format!(
        "{{\n\
         \"Dhcp4\": {{\n\
         \x20   # The interfaces of the networks this machine serves with a pool, and no\n\
         \x20   # other: a server answering on somebody else's uplink breaks their network.\n\
         \x20   \"interfaces-config\": {{\n\
         \x20       \"interfaces\": [\n\
         {}\n\
         \x20       ],\n\
         \x20       # An interface there without its address yet -- its appearing started\n\
         \x20       # Kea, before NetworkManager gave it the address -- has no socket\n\
         \x20       # opened on it: tried again every five seconds, for as long as Kea runs.\n\
         \x20       \"service-sockets-max-retries\": {},\n\
         \x20       \"service-sockets-retry-wait-time\": 5000\n\
         \x20   }},\n\
         \x20   # The leases, kept in Kea's state directory across a restart.\n\
         \x20   \"lease-database\": {{\n\
         \x20       \"type\": \"memfile\",\n\
         \x20       \"persist\": true,\n\
         \x20       \"lfc-interval\": 3600\n\
         \x20   }},\n\
         \x20   # The one server of these networks: a client asking for an address that is\n\
         \x20   # not its own here is told so at once.\n\
         \x20   \"authoritative\": true,\n\
         \x20   # Twelve hours, renewed at half of it and rebound at seven eighths.\n\
         \x20   \"valid-lifetime\": {LEASE},\n\
         \x20   \"calculate-tee-times\": true,\n\
         \x20   # A client's address written down is found before any other.\n\
         \x20   \"reservations-lookup-first\": true,\n\
         \x20   # The name a client asks for, of letters, digits, dots and hyphens alone,\n\
         \x20   # qualified with its network's domain and kept with its lease. Nothing is\n\
         \x20   # sent to a DNS server: the resolver is told by a service that reads it.\n\
         \x20   \"ddns-send-updates\": false,\n\
         \x20   \"hostname-char-set\": \"[^A-Za-z0-9.-]\",\n\
         \x20   \"hostname-char-replacement\": \"\",\n\
         \x20   \"subnet4\": [\n\
         {}\n\
         \x20   ]\n\
         }}\n\
         }}\n",
        interfaces.join(",\n"),
        u32::MAX,
        subnets.join(",\n"),
    )
}

/// A network this machine hands addresses out on.
///
/// The rich face (§5b): everything Kea can be told about one network, minus
/// everything this module has already decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pooled {
    /// The logical name, which is also its interface's.
    pub network: String,
    /// This machine's address on it, without its prefix length: what a
    /// client is told its router, its resolver and its clock are.
    pub address: String,
    /// The network itself, `192.168.10.0/24`.
    pub subnet: String,
    /// The first and last address handed out.
    pub pool: (String, String),
    /// The domain names on this network live under: its own subdomain, the
    /// one it declares or its name (decision 0076). Told to its clients, and
    /// what a lease's name is qualified with -- always, so that no client
    /// names a name at the top of the tree, or one directly under the
    /// instance's domain, where it could be a public one.
    pub domain: String,
    /// Clients whose address was written down, by hardware address.
    ///
    /// A configuration that names a client's address in a firewall rule and
    /// lets DHCP hand that address to somebody else has written a rule that
    /// protects a machine it did not mean. So an address that was written down
    /// is an address that is kept for the machine it was written for.
    pub reserved: Vec<Reservation>,
    /// The project's other machines that take their address here by DHCP
    /// (round 15): the name each one's lease asks for, which is its alone.
    pub members: Vec<Member>,
    /// The names under [`Pooled::domain`] the network publishes already --
    /// the machines' the configuration gives -- which no lease takes.
    pub taken: Vec<String>,
}

/// A machine of the project that takes its address on a network by DHCP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// The name its lease is answered by: its own, under the network's
    /// domain.
    pub name: String,
    /// The hardware address it is on the network by, which the name is
    /// given to alone -- and, where the configuration does not know it, to
    /// no client.
    pub hardware: Option<String>,
    /// The names it is answered by besides, at its lease's address: its
    /// whole name, where that is another.
    pub aliases: Vec<String>,
}

/// One client that always gets the same address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    /// The hardware address, which is how the client is recognised.
    pub mac: String,
    /// The address it is given.
    pub address: String,
}

/// Hand addresses out on a network: its part of Kea's configuration.
///
/// The interface other modules call (§5a).
///
/// # Errors
///
/// [`Error::Unsupported`] for a network whose subnet is none, which the check
/// step refuses before a build; [`Error::Tree`] naming the file.
pub fn pool(build: &mut Build<'_>, pooled: &Pooled) -> Result<(), Error> {
    let Pooled {
        network,
        address,
        subnet,
        pool: (first, last),
        domain,
        reserved,
        members,
        taken,
    } = pooled;
    let Some((octets, length)) = atomos_config::schema::networks::parse_cidr(subnet)
        .filter(|(octets, _)| u32::from_be_bytes(*octets) != 0)
    else {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the network {network} is on {subnet:?}, which is no network: the check step \
                 refuses that before a build"
            ),
        });
    };
    // Kea's number for it: its first address, as the 32 bits it is. Unique on
    // a machine, as two networks it serves do not overlap, and the same at
    // every build, which a lease is kept against.
    let id = u32::from_be_bytes(octets);
    let base = octets.map(|octet| octet.to_string()).join(".");
    let options = [
        format!("{{ \"name\": \"routers\", \"data\": \"{address}\" }}"),
        format!("{{ \"name\": \"domain-name-servers\", \"data\": \"{address}\" }}"),
        // Where there is DHCP there is time, and nothing in the
        // configuration asked for it.
        format!("{{ \"name\": \"ntp-servers\", \"data\": \"{address}\" }}"),
        format!("{{ \"name\": \"domain-name\", \"data\": \"{domain}\" }}"),
    ];
    let mut out = format!(
        "{{\n\
         \x20   # Kea's number for {network}: its first address, as 32 bits.\n\
         \x20   \"id\": {id},\n\
         \x20   \"subnet\": \"{subnet}\",\n\
         \x20   \"pools\": [ {{ \"pool\": \"{first} - {last}\" }} ],\n\
         \x20   # The router, the resolver and the clock: this machine; and the domain\n\
         \x20   # a name here is under, which a lease's name is qualified with.\n\
         \x20   \"option-data\": [\n\
         \x20       {}\n\
         \x20   ],\n\
         \x20   \"ddns-qualifying-suffix\": \"{domain}\"",
        options.join(",\n        ")
    );
    if !reserved.is_empty() {
        let kept: Vec<String> = reserved
            .iter()
            .map(|reservation| {
                format!(
                    "{{ \"hw-address\": \"{}\", \"ip-address\": \"{}\" }}",
                    reservation.mac, reservation.address
                )
            })
            .collect();
        let _ = write!(
            out,
            ",\n    # Kept for the client it was written down for.\n    \"reservations\": [\n        \
             {}\n    ]",
            kept.join(",\n        ")
        );
    }
    out.push_str("\n}\n");
    systemfile::install(
        build.image,
        &SystemFile {
            path: subnet_file(network),
            contents: out,
            because: format!("networks.{network}.dhcp, which this machine hands out"),
        },
    )?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: lease_names_file(network),
            contents: names(id, (&base, length), domain, members, taken),
            because: format!("what a lease on {network} may be named (decision 0076)"),
        },
    )
}

/// What a network's leases may be named: the file [`PROGRAM`] reads for the
/// network numbered `id`, at `base` of `length`, under `domain`.
fn names(
    id: u32,
    (base, length): (&str, u8),
    domain: &str,
    members: &[Member],
    taken: &[String],
) -> String {
    let mut names = format!(
        "# The network: Kea's number for it, its first address and its prefix's\n\
         # length, and the domain a lease's name is under -- one label, qualified\n\
         # with it.\n\
         network {id} {base} {length} {domain}\n\
         # A label no lease here is named by: what a client finds a proxy's\n\
         # configuration by unasked, and the loopback's name.\n"
    );
    for label in NEVER_GIVEN {
        let _ = writeln!(names, "refused {label}");
    }
    // The machine's own name among them, always: never a lease's.
    names.push_str("# A name the network publishes already, which no lease takes.\n");
    for name in taken {
        let _ = writeln!(names, "taken {name}");
    }
    if !members.is_empty() {
        names.push_str(
            "# A machine of the project that takes its address here: its name, given\n\
             # to the lease of its hardware address alone -- to none, where that is\n\
             # not known (-) -- and the names that lease is answered by besides.\n",
        );
    }
    for member in members {
        let _ = writeln!(
            names,
            "reserved {} {}",
            member.name,
            member.hardware.as_deref().unwrap_or("-")
        );
        if !member.aliases.is_empty() {
            let _ = writeln!(names, "alias {} {}", member.name, member.aliases.join(" "));
        }
    }
    names
}

/// The program that tells the resolver the names of the leases, its places
/// filled.
fn program() -> String {
    PROGRAM_TEXT
        .replace("@LEASES@", LEASES)
        .replace("@NAMES@", NAMES)
        .replace("@TTL@", &unbound::TTL.to_string())
        .replace("@RETOLD@", &RETOLD.to_string())
}

/// What tells the resolver the names of the leases (M5.4, decision 0076).
///
/// Kea tells nobody anything: it keeps its leases in its own file, and this
/// program -- a service of its own, as a user of its own, with nothing but
/// the right to read that file and to reach Unbound's control socket --
/// reads them, every time a line is added to it, and tells Unbound what
/// they are now. Read whole, never followed lease by lease: what Kea's file
/// says is what is answered, in whatever order Kea wrote it, and a name
/// missed is answered at the next line. Everything Kea wrote is somebody
/// else's words, held to what a lease may be called before a byte of it
/// reaches the resolver: a client names itself, so its name is one label,
/// lower-cased, under its network's domain -- the only domain Kea's file
/// may name it under; the address is in the network the lease is on, and
/// the lease is one Kea still holds.
///
/// And nobody's name is taken: a label the network's file refuses, a name
/// it publishes or answers a lease by besides its own, and a name of the
/// project's machines but by the lease of the hardware address it is bound
/// to on its network, are no client's. Of the clients left asking for one
/// name, the one that holds it keeps it while its lease lasts, and the first
/// to ask for it is given it when it is free. Each refusal is said once on standard
/// error, at the journal's warning, with the name, the hardware address and
/// the address -- what was validated, and nothing else Kea wrote.
///
/// What it told Unbound it keeps, so that a name no lease has any more is
/// taken back, and who holds which name is known at the next reading;
/// every name a lease has is told again each time, which Unbound keeps
/// once. It tells again every [`RETOLD`] seconds besides, whether or not
/// Kea wrote anything: what Unbound forgets of its own -- at a reload,
/// which reads its configuration again and drops whatever it was told -- it
/// is told again within that time.
const PROGRAM_TEXT: &str = r#"#!/bin/sh
# Written by atomos: tells Unbound the names of the addresses Kea hands out,
# read from Kea's own file of leases (M5.4, decision 0076).
# Changes here are replaced on the next build; change the configuration instead.
set -u
leases=@LEASES@
names=@NAMES@
answered=${STATE_DIRECTORY:?}/answered
refused=${STATE_DIRECTORY:?}/refused
ttl=@TTL@

# Kea's leases as Kea reads them at its start: the file its cleanup made, or
# the two it makes that from, then the file it writes to now.
files() {
    if [ -f "$leases.completed" ]; then
        echo "$leases.completed"
    else
        for earlier in "$leases.2" "$leases.1"; do
            if [ -f "$earlier" ]; then echo "$earlier"; fi
        done
    fi
    if [ -f "$leases" ]; then echo "$leases"; fi
}

# Every record the leases name now, a line each, as Unbound takes it; and
# every lease refused its name, a line each in the file of refusals.
named='
function number(address, octet,   count, i) {
    count = split(address, octet, ".")
    if (count != 4) return -1
    for (i = 1; i <= 4; i++)
        if (octet[i] !~ /^[0-9]+$/ || length(octet[i]) > 3 || octet[i] + 0 > 255) return -1
    return ((octet[1] * 256 + octet[2]) * 256 + octet[3]) * 256 + octet[4]
}
function refuse(name, address, why) {
    print name " " hardware[address] " " address " " why > refusals
}
function keeps(one, other, name) {
    if (holder[name] == one) return 1
    if (holder[name] == other) return 0
    if (since[one] != since[other]) return since[one] < since[other]
    return one < other
}
phase == "names" && FNR == 1 { on = "" }
phase == "names" && $1 == "network" && NF == 5 {
    on = $2; first[$2] = number($3); size[$2] = 2 ^ (32 - $4); domain[$2] = $5; next
}
phase == "names" && $1 == "refused" && NF == 2 && on != "" { never[on, $2] = 1; next }
phase == "names" && $1 == "taken" && NF == 2 { taken[$2] = 1; next }
phase == "names" && $1 == "reserved" && NF == 3 && on != "" { bound[$2] = $3; next }
phase == "names" && $1 == "alias" && NF >= 3 {
    for (i = 3; i <= NF; i++) { also[$2] = also[$2] " " $i; taken[$i] = 1 }
    next
}
phase == "answered" && NF == 5 && $3 == "IN" && $4 == "A" {
    name = $1; sub(/\.$/, "", name); holder[name] = $5; next
}
phase == "leases" && FNR == 1 {
    fields = NF
    for (i = 1; i <= NF; i++) column[$i] = i
    next
}
phase == "leases" && NF == fields && column["address"] && column["hostname"] && column["hwaddr"] {
    address = $column["address"]
    subnet[address] = $column["subnet_id"]; hostname[address] = $column["hostname"]
    expire[address] = $column["expire"]; lifetime[address] = $column["valid_lifetime"]
    state[address] = $column["state"]; hardware[address] = tolower($column["hwaddr"])
}
END {
    for (address in subnet) {
        id = subnet[address]
        if (state[address] != "0" || lifetime[address] + 0 <= 0 || expire[address] + 0 <= now) continue
        if (!(id in domain)) continue
        at = number(address)
        if (at < 0 || at < first[id] || at >= first[id] + size[id]) continue
        name = tolower(hostname[address]); sub(/\.$/, "", name)
        label = name; under = ""
        if (index(name, ".")) { label = substr(name, 1, index(name, ".") - 1); under = substr(name, index(name, ".") + 1) }
        if (under != "" && under != domain[id]) continue
        if (length(label) > 63 || label !~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/) continue
        name = label "." domain[id]
        if (hardware[address] !~ /^[0-9a-f][0-9a-f](:[0-9a-f][0-9a-f])*$/) hardware[address] = "-"
        if ((id, label) in never) { refuse(name, address, "never"); continue }
        if (name in taken) { refuse(name, address, "published"); continue }
        if (name in bound && (bound[name] == "-" || bound[name] != hardware[address])) {
            refuse(name, address, "reserved"); continue
        }
        since[address] = expire[address] - lifetime[address]
        asking[name, ++count[name]] = address
    }
    for (name in count) {
        keeper = asking[name, 1]
        for (i = 2; i <= count[name]; i++) if (keeps(asking[name, i], keeper, name)) keeper = asking[name, i]
        for (i = 1; i <= count[name]; i++) if (asking[name, i] != keeper) refuse(name, asking[name, i], "held")
        split(keeper, octet, ".")
        print name ". " ttl " IN A " keeper
        aliases = split(also[name], alias, " ")
        for (i = 1; i <= aliases; i++) print alias[i] ". " ttl " IN A " keeper
        print octet[4] "." octet[3] "." octet[2] "." octet[1] ".in-addr.arpa. " ttl " IN PTR " name "."
    }
}'

# Why a lease was refused its name, as the journal says it.
because() {
    case $1 in
    never) echo "a name no client is given" ;;
    published) echo "a name the network publishes already" ;;
    reserved) echo "the name of a machine of the project, bound to another hardware address or to none" ;;
    held) echo "held by another lease while it lasts" ;;
    esac
}

# Tell Unbound what the leases name now, and take back what they no longer
# do: a name by its every record, the ones it still has told again after.
# Every refusal not said before is said first, at the journal's warning.
tell() {
    set -- "$names"/*.conf
    [ -f "$1" ] || return 0
    [ -f "$answered" ] || : > "$answered"
    [ -f "$refused" ] || : > "$refused"
    : > "$refused.new"
    awk -v now="$(date +%s)" -v ttl="$ttl" -v refusals="$refused.new" "$named" phase=names "$@" \
        phase=answered "$answered" FS=, phase=leases $(files) | LC_ALL=C sort -u > "$answered.new" \
        || return 1
    LC_ALL=C sort -u -o "$refused.new" "$refused.new"
    LC_ALL=C comm -13 "$refused" "$refused.new" | while read -r name hardware address why; do
        echo "<4>refused $name to $hardware at $address: $(because "$why")" >&2
    done
    mv "$refused.new" "$refused"
    LC_ALL=C comm -23 "$answered" "$answered.new" | cut -d ' ' -f 1 | LC_ALL=C sort -u \
        | /usr/sbin/unbound-control local_datas_remove > /dev/null || return 1
    /usr/sbin/unbound-control local_datas < "$answered.new" > /dev/null || return 1
    mv "$answered.new" "$answered"
}

tell
# Every line Kea adds is a lease handed out, renewed, released or ended --
# followed by its name across Kea's cleanup, which moves the file aside and
# starts another -- and every few seconds besides, which tells Unbound again
# what a reload of its own made it forget.
{
    tail -n 1 -F "$leases" 2> /dev/null &
    while sleep @RETOLD@; do echo; done
} | while read -r _; do tell; done
"#;

/// The module itself, for the registry.
///
/// It contributes no steps: the `networks` block says which networks exist and
/// which hand addresses out, and that module calls this one (§5a).
#[derive(Debug)]
pub struct Kea;

impl Module for Kea {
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
        &[systemfile::ID, systemd::ID, apt::ID, unbound::ID]
    }

    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        Ok(Vec::new())
    }

    fn run(&self, step: &Step, _: &mut Build<'_>) -> Result<(), Error> {
        Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "a step arrived -- {:?} -- and this module contributes none. A network's \
                 addresses are asked for through `kea::hand_out` and `kea::pool`, by the module \
                 that knows which networks there are",
                step.summary
            ),
        })
    }
}
