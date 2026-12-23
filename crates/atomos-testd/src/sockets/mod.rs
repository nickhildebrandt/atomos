// SPDX-License-Identifier: Apache-2.0

//! Every socket and bus name of the machine, recorded and attributed to the
//! unit that owns it (roadmap M3.170): what
//! the machine holds when it runs, held to what its configuration derived.
//! The record verifies the derivation; it never decides it (no conflict is
//! judged at boot).
//!
//! **What is read** ([`machine`]): every socket of the machine's network
//! namespace by the kernel's sockets' diagnostics, on atomos-netlink's one
//! layer (decision 0312) -- TCP, UDP and raw sockets of both of the
//! internet's families, Unix and packet sockets --; the control groups by
//! their inodes; which processes hold each socket, by their descriptors;
//! the listen lists of systemd's socket units; the bus names owned on the
//! system bus and their owners' processes; the machine's links and
//! addresses; the ephemeral ports' range.
//!
//! **Who owns a socket** ([`owner`]), by these rules alone:
//!
//! 1. An internet or raw socket is the unit's whose control group the kernel
//!    says it was made in (`INET_DIAG_CGROUP_ID`), while that group is
//!    there. A socket the kernel makes for an interface and no process holds
//!    is made in the group of whatever asked the kernel for it -- NFS's
//!    server, a VXLAN's configurer -- and is so attributed; but a UDP socket
//!    no process holds at the port of a `WireGuard` access or link the
//!    configuration declares (the claim's fields) is that interface's, and
//!    its module's, whichever process brought the interface up and whether
//!    its group is there still.
//! 2. A Unix or packet socket, of which the kernel says no group, is the
//!    units' whose processes hold it.
//! 3. A socket of PID 1's group, or one PID 1 holds, is the socket unit's
//!    whose listen list names its address (socket activation); one no
//!    socket unit names is the units' whose other processes hold it -- a
//!    connection a socket unit accepted and handed to its service's
//!    instance --, and else the service manager's own (`init.scope`).
//! 4. A socket of a unit in the test's slice ([`atomos_test_world::TEST_SLICE`])
//!    is the test harness's -- the daemon's own listeners and clients, a
//!    breaker's --, placed apart by where it runs, never by a name.
//! 5. A connection the kernel keeps after its socket was closed
//!    (`TIME_WAIT`, or orphaned while it closes, held by no file) is a
//!    closed connection's; one being accepted (`SYN_RECV`) is its
//!    listener's.
//!
//! A unit is a group whose name is one of systemd's units that hold
//! processes (`.service`, `.scope`, `.socket`, `.mount`, `.swap`); a slice,
//! the root, a group of no unit and a group that is gone name none. A bus
//! name is the unit's whose process owns it.
//!
//! **Its kind** ([`kind`]): a listener (TCP in `LISTEN`; UDP bound and not
//! connected; a Unix stream listener, or a Unix datagram socket bound to a
//! name and not connected), a client's socket on a port of the ephemeral
//! range, a connection at a port outside it, a raw or a packet socket.
//!
//! **Its key** ([`key`]): a listener and a bus name are each said as the
//! object decision 0275's vocabulary keys it -- `listen:` refined by
//! roadmap M3.165, `dbus:` -- the one spelling the declarations and
//! the judging of what overlaps use, from the leaf of owned objects both
//! sides link (`atomos-objects`).
//!
//! **Two claims** ([`attributed`], [`declared`]): every socket and bus name
//! has an owner by one of these rules; and every TCP listener outside the
//! harness that listens on an address of one of the machine's networks is
//! at a port `openings` declares on such a network. Everything is said, a
//! line each, on the machine's console after each summary ([`said`]).

pub(crate) mod machine;
pub(crate) mod unowned;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU16;
use std::ops::RangeInclusive;

use atomos_netlink::diagnostics::{
    self, CLOSE, InetSocket, KernelSocket, LISTEN, PacketSocket, Transport, UnixName, UnixSocket,
};
use atomos_objects::{
    AbstractName, Bus, DbusName, DeviceName, Endpoint, NetworkNamespace, Object, Port, Sharing,
    SocketKey, SocketPath, UnixType,
};
use atomos_test_world::claim::{Check, Claim, NetworkRole};

/// PID 1's unit: the service manager's own group.
const MANAGER: &str = "init.scope";

/// What every line said of the sockets begins with.
const SAID: &str = "SOCKET ";

/// How many unattributed or undeclared ones a failure names before it
/// counts the rest.
const NAMED: usize = 8;

/// The kinds of systemd's units that hold processes (systemd.unit(5)).
const UNIT_KINDS: [&str; 5] = [".service", ".scope", ".socket", ".mount", ".swap"];

/// `TCP_TIME_WAIT`, `TCP_SYN_RECV` and `TCP_NEW_SYN_RECV`.
const TIME_WAIT: u8 = 6;
const SYN_RECV: u8 = 3;
const NEW_SYN_RECV: u8 = 12;
/// The states of a TCP connection closing after its socket's file was
/// closed: `FIN_WAIT1`, `FIN_WAIT2`, `CLOSING`, `LAST_ACK`.
const ORPHANED: [u8; 4] = [4, 5, 11, 9];

/// `SOCK_STREAM`, `SOCK_DGRAM`, `SOCK_RAW`, `SOCK_SEQPACKET`.
const STREAM: u8 = 1;
const DATAGRAM: u8 = 2;
const RAW: u8 = 3;
const SEQPACKET: u8 = 5;

/// A process holding a socket, and the control group it runs in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Holder {
    /// Its process ID.
    pub(crate) pid: u32,
    /// Its group's path, as `/proc/<pid>/cgroup` says it.
    pub(crate) group: String,
}

/// One address a socket unit listens on, as systemd says it
/// (`systemctl show`'s `Listen=`): `[::]:22`, `0.0.0.0:53`, `/run/x`,
/// `@abstract`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listening {
    /// The socket unit.
    pub(crate) unit: String,
    /// What it activates (`Triggers=`).
    pub(crate) activates: Vec<String>,
    /// The address.
    pub(crate) address: String,
}

/// A bus name owned on the system bus, and its owner's process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BusName {
    /// The well-known name.
    pub(crate) name: String,
    /// Its owner's process ID, none where the bus said none.
    pub(crate) pid: Option<u32>,
}

/// What the machine says, read at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Facts {
    /// Every socket of its network namespace.
    pub(crate) sockets: Vec<KernelSocket>,
    /// Each control group by its directory's inode: its path, `/` for the
    /// root.
    pub(crate) groups: BTreeMap<u64, String>,
    /// Each socket by its inode: the processes that hold it.
    pub(crate) holders: BTreeMap<u32, Vec<Holder>>,
    /// Every process of the machine either reading saw, by its ID: its
    /// group's path -- what a bus name's owner is placed by.
    pub(crate) processes: BTreeMap<u32, String>,
    /// Every address a socket unit listens on.
    pub(crate) listening: Vec<Listening>,
    /// The bus names owned on the system bus.
    pub(crate) names: Vec<BusName>,
    /// The ports the kernel picks a client's from
    /// (`net.ipv4.ip_local_port_range`).
    pub(crate) ephemeral: RangeInclusive<u16>,
    /// The machine's links by their indices: their names.
    pub(crate) links: BTreeMap<u32, String>,
    /// Every address of the machine, and the index of the link it is on.
    pub(crate) addresses: Vec<(IpAddr, u32)>,
}

/// Who owns a socket or a bus name, by which rule.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Owner {
    /// One or more units: the one whose group made it, or those whose
    /// processes hold it or own the name.
    Units(BTreeSet<String>),
    /// A socket unit, by its listen list: what systemd made and activates.
    Activated {
        /// The socket unit.
        socket: String,
        /// What it activates.
        activates: Vec<String>,
    },
    /// The service manager's own: PID 1's, in no socket unit's list.
    Manager,
    /// The test harness's: units of the test's slice.
    Harness(BTreeSet<String>),
    /// A connection the kernel keeps after its socket was closed.
    Closed,
    /// A socket the kernel holds for an interface the configuration
    /// declares: its module and its name.
    Interface(String),
    /// No rule names one, and why.
    Unknown(String),
}

impl Owner {
    /// How a line says it.
    pub(crate) fn said(&self) -> String {
        match self {
            Self::Units(units) => format!("unit {}", joined(units)),
            Self::Activated { socket, activates } if activates.is_empty() => {
                format!("socket {socket}")
            }
            Self::Activated { socket, activates } => {
                format!("socket {socket} activating {}", activates.join(","))
            }
            Self::Manager => format!("manager {MANAGER}"),
            Self::Harness(units) => format!("harness {}", joined(units)),
            Self::Closed => "closed connection".to_owned(),
            Self::Interface(interface) => format!("interface {interface}"),
            Self::Unknown(why) => format!("unknown: {why}"),
        }
    }
}

/// Names apart by commas.
fn joined(names: &BTreeSet<String>) -> String {
    names
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(",")
}

/// What a socket is to whoever reaches it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Kind {
    /// It waits for what comes.
    Listener,
    /// A client's socket on a port of the ephemeral range, which the
    /// kernel picks a client's from.
    Ephemeral,
    /// A connection at a port outside it -- one a listener accepted, a
    /// client's at a port of its own --, or a Unix socket connected to one
    /// peer or bound to no name.
    Connection,
    /// A raw socket of an IP protocol.
    Raw,
    /// A packet socket.
    Packet,
}

impl Kind {
    /// How a line says it.
    const fn word(self) -> &'static str {
        match self {
            Self::Listener => "listener",
            Self::Ephemeral => "ephemeral",
            Self::Connection => "connection",
            Self::Raw => "raw",
            Self::Packet => "packet",
        }
    }
}

/// One socket, recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Recorded {
    /// The socket, as the kernel says it.
    pub(crate) socket: KernelSocket,
    /// Its kind.
    pub(crate) kind: Kind,
    /// Its owner.
    pub(crate) owner: Owner,
    /// The processes that hold it.
    pub(crate) holders: Vec<u32>,
}

/// The machine's sockets and bus names, each recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Inventory {
    /// Every socket.
    pub(crate) sockets: Vec<Recorded>,
    /// Every bus name and its owner.
    pub(crate) names: Vec<(BusName, Owner)>,
}

/// The unit a group's path names: the slices from the root, then the unit
/// that holds it -- the one reader of a group's path (decision 0216) --,
/// where it is one of systemd's units that hold processes.
fn placed(group: &str) -> Option<atomos_peer::unit::Placement> {
    let placement = atomos_peer::unit::group(&format!("0::{group}\n"))
        .ok()?
        .holder()?;
    UNIT_KINDS
        .iter()
        .any(|kind| placement.unit.ends_with(kind))
        .then_some(placement)
}

/// The owner of what the processes of `groups` hold or own: the harness
/// where every unit is the test slice's, PID 1's own where its group is
/// among them; none where no group is a unit's.
fn of_groups<'a>(groups: impl IntoIterator<Item = &'a str>) -> Result<Owner, String> {
    let mut units = BTreeSet::new();
    let mut harness = BTreeSet::new();
    let mut nowhere = BTreeSet::new();
    for group in groups {
        match placed(group) {
            Some(placement)
                if placement
                    .slices
                    .iter()
                    .any(|slice| slice == atomos_test_world::TEST_SLICE) =>
            {
                harness.insert(placement.unit);
            }
            Some(placement) => {
                units.insert(placement.unit);
            }
            None => {
                nowhere.insert(group.to_owned());
            }
        }
    }
    if units.is_empty() && harness.is_empty() {
        return Err(if nowhere.is_empty() {
            "held by no process".to_owned()
        } else {
            format!(
                "in the control group {}, which is no unit's",
                joined(&nowhere)
            )
        });
    }
    Ok(if units.is_empty() {
        Owner::Harness(harness)
    } else {
        units.extend(harness);
        Owner::Units(units)
    })
}

/// Whether `listening` -- as systemd says a socket unit's address -- is
/// where `socket` is.
fn listens_at(listening: &str, socket: &KernelSocket) -> bool {
    match socket {
        KernelSocket::Inet(_, socket) => listening.parse::<SocketAddr>().is_ok_and(|address| {
            address == socket.local
                || (address.port() == socket.local.port()
                    && address.ip().is_unspecified()
                    && socket.local.ip().is_unspecified())
        }),
        KernelSocket::Unix(UnixSocket {
            name: Some(UnixName::Path(path)),
            ..
        }) => listening.as_bytes() == path.as_slice(),
        KernelSocket::Unix(UnixSocket {
            name: Some(UnixName::Abstract(name)),
            ..
        }) => listening
            .strip_prefix('@')
            .is_some_and(|listening| listening.as_bytes() == name.as_slice()),
        KernelSocket::Unix(_) | KernelSocket::Packet(_) => false,
    }
}

/// PID 1's socket's owner: the socket unit whose list names it; else the
/// units whose processes other than PID 1 hold it, of `holders`; else the
/// manager's own.
fn activated(socket: &KernelSocket, facts: &Facts, holders: &[Holder]) -> Owner {
    facts
        .listening
        .iter()
        .find(|listening| listens_at(&listening.address, socket))
        .map_or_else(
            || {
                of_groups(
                    holders
                        .iter()
                        .map(|holder| holder.group.as_str())
                        .filter(|group| !manager_s(group)),
                )
                .unwrap_or(Owner::Manager)
            },
            |listening| Owner::Activated {
                socket: listening.unit.clone(),
                activates: listening.activates.clone(),
            },
        )
}

/// Whether a group's path is PID 1's.
fn manager_s(group: &str) -> bool {
    placed(group).is_some_and(|placement| placement.slices.is_empty() && placement.unit == MANAGER)
}

/// Who owns `socket`, by the rules of the module's words, the tunnels the
/// configuration declares by their ports; a connection being accepted is
/// its listener's, which [`inventory`] reads.
pub(crate) fn owner(
    socket: &KernelSocket,
    facts: &Facts,
    tunnels: &BTreeMap<u16, String>,
) -> Owner {
    let holders = facts
        .holders
        .get(&socket.inode())
        .map_or(&[][..], Vec::as_slice);
    let by_holders = || {
        if holders.iter().any(|holder| manager_s(&holder.group)) {
            return activated(socket, facts, holders);
        }
        of_groups(holders.iter().map(|holder| holder.group.as_str())).unwrap_or_else(Owner::Unknown)
    };
    let KernelSocket::Inet(_, inet) = socket else {
        return by_holders();
    };
    if inet.state == TIME_WAIT
        || (inet.inode == 0 && ORPHANED.contains(&inet.state) && holders.is_empty())
    {
        return Owner::Closed;
    }
    if let (KernelSocket::Inet(Transport::Udp, _), Some(interface), true) =
        (socket, tunnels.get(&inet.local.port()), holders.is_empty())
    {
        return Owner::Interface(interface.clone());
    }
    match inet.cgroup.map(|id| facts.groups.get(&id)) {
        Some(Some(group)) if manager_s(group) => activated(socket, facts, holders),
        Some(Some(group)) => match of_groups([group.as_str()]) {
            Ok(owner) => owner,
            Err(why) => Owner::Unknown(why),
        },
        // A group that is gone: its holders say whose it is now, where a
        // process still holds it.
        Some(None) if !holders.is_empty() => by_holders(),
        Some(None) => Owner::Unknown(format!(
            "made in control group {}, which is gone, and held by no process",
            inet.cgroup.unwrap_or_default()
        )),
        None => by_holders(),
    }
}

/// What `socket` is, ports in `ephemeral` being a client's.
pub(crate) fn kind(socket: &KernelSocket, ephemeral: &RangeInclusive<u16>) -> Kind {
    match socket {
        KernelSocket::Inet(Transport::Tcp, inet) if inet.state == LISTEN => Kind::Listener,
        KernelSocket::Inet(Transport::Udp, inet) if inet.state == CLOSE => Kind::Listener,
        KernelSocket::Inet(Transport::Tcp | Transport::Udp, inet)
            if ephemeral.contains(&inet.local.port()) =>
        {
            Kind::Ephemeral
        }
        KernelSocket::Inet(Transport::Raw, _) => Kind::Raw,
        KernelSocket::Unix(unix) if unix.state == LISTEN => Kind::Listener,
        KernelSocket::Unix(unix)
            if unix.kind == DATAGRAM && unix.name.is_some() && unix.peer.is_none() =>
        {
            Kind::Listener
        }
        KernelSocket::Inet(Transport::Tcp | Transport::Udp, _) | KernelSocket::Unix(_) => {
            Kind::Connection
        }
        KernelSocket::Packet(_) => Kind::Packet,
    }
}

/// Every socket and bus name of `facts`, recorded, the tunnels the
/// configuration declares by their ports.
pub(crate) fn inventory(facts: &Facts, tunnels: &BTreeMap<u16, String>) -> Inventory {
    let mut sockets: Vec<Recorded> = facts
        .sockets
        .iter()
        .map(|socket| Recorded {
            socket: socket.clone(),
            kind: kind(socket, &facts.ephemeral),
            owner: owner(socket, facts, tunnels),
            holders: facts
                .holders
                .get(&socket.inode())
                .map_or_else(Vec::new, |holders| {
                    holders.iter().map(|holder| holder.pid).collect()
                }),
        })
        .collect();
    // A connection being accepted is its listener's: the one at its port
    // that takes its address.
    let listeners: Vec<(InetSocket, Owner)> = sockets
        .iter()
        .filter_map(|recorded| match &recorded.socket {
            KernelSocket::Inet(Transport::Tcp, inet) if inet.state == LISTEN => {
                Some((inet.clone(), recorded.owner.clone()))
            }
            _ => None,
        })
        .collect();
    for recorded in &mut sockets {
        if let KernelSocket::Inet(Transport::Tcp, inet) = &recorded.socket
            && matches!(inet.state, SYN_RECV | NEW_SYN_RECV)
        {
            recorded.owner = listeners
                .iter()
                .find(|(listener, _)| {
                    listener.local.port() == inet.local.port() && takes(listener, inet.local.ip())
                })
                .map_or_else(
                    || Owner::Unknown("being accepted, and no listener at its port".to_owned()),
                    |(_, owner)| owner.clone(),
                );
        }
    }
    let names = facts
        .names
        .iter()
        .map(|name| {
            let owner = match name.pid.and_then(|pid| facts.processes.get(&pid)) {
                Some(group) if manager_s(group) => Owner::Manager,
                Some(group) => of_groups([group.as_str()]).unwrap_or_else(Owner::Unknown),
                None => Owner::Unknown("its owner's process is not known".to_owned()),
            };
            (name.clone(), owner)
        })
        .collect();
    Inventory { sockets, names }
}

/// A listener of TCP or UDP that a unit listens at ([`listeners_of`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Held {
    /// Its port, as a claim writes one: `tcp/8080`, `udp/53`.
    pub(crate) port: String,
    /// Where it listens.
    pub(crate) local: SocketAddr,
    /// The socket unit that holds it for the unit and starts the unit by it
    /// (rule 3), where one does: none for a socket of the unit's own.
    pub(crate) by: Option<String>,
}

/// Each listener of TCP or UDP of `inventory` that is `unit`'s -- made in
/// its group or held by its processes (rules 1 and 2) -- or that a socket
/// unit holds and starts `unit` by (rule 3): where a service listens,
/// whether it opens its sockets itself or is handed them by its socket.
/// A listener is a TCP socket in `LISTEN` and a UDP socket bound and not
/// connected ([`kind`]).
pub(crate) fn listeners_of(inventory: &Inventory, unit: &str) -> Vec<Held> {
    inventory
        .sockets
        .iter()
        .filter(|recorded| recorded.kind == Kind::Listener)
        .filter_map(|recorded| {
            let (transport, inet) = match &recorded.socket {
                KernelSocket::Inet(Transport::Tcp, inet) => ("tcp", inet),
                KernelSocket::Inet(Transport::Udp, inet) => ("udp", inet),
                _ => return None,
            };
            let by = match &recorded.owner {
                Owner::Units(units) if units.contains(unit) => None,
                Owner::Activated { socket, activates }
                    if activates.iter().any(|activated| activated == unit) =>
                {
                    Some(socket.clone())
                }
                _ => return None,
            };
            Some(Held {
                port: format!("{transport}/{}", inet.local.port()),
                local: inet.local,
                by,
            })
        })
        .collect()
}

/// Whether `listener` takes what is sent to `address` at its port: bound
/// there, to its family's wildcard, or -- an IPv6 socket at `::` that is
/// not IPv6's alone -- to IPv4's too; an IPv4 address mapped into IPv6 read
/// as itself.
fn takes(listener: &InetSocket, address: IpAddr) -> bool {
    let address = address.to_canonical();
    let bound = listener.local.ip().to_canonical();
    match bound {
        _ if bound == address => true,
        IpAddr::V4(bound) => bound.is_unspecified() && address.is_ipv4(),
        IpAddr::V6(bound) => bound.is_unspecified() && (address.is_ipv6() || !listener.v6only),
    }
}

/// The claim that every socket and bus name has an owner by one of the
/// module's rules: what holds, counted; what does not, named.
pub(crate) fn attributed(inventory: &Inventory) -> crate::answer::Answer {
    let unknown: Vec<String> = inventory
        .sockets
        .iter()
        .filter(|recorded| matches!(recorded.owner, Owner::Unknown(_)))
        .map(|recorded| format!("{} ({})", ends(&recorded.socket), recorded.owner.said()))
        .chain(
            inventory
                .names
                .iter()
                .filter(|(_, owner)| matches!(owner, Owner::Unknown(_)))
                .map(|(name, owner)| format!("bus name {} ({})", name.name, owner.said())),
        )
        .collect();
    if unknown.is_empty() {
        let units: BTreeSet<String> = inventory
            .sockets
            .iter()
            .map(|recorded| recorded.owner.said())
            .collect();
        return crate::answer::Answer::Measured(format!(
            "{} sockets and {} bus names, each attributed: {} owners",
            inventory.sockets.len(),
            inventory.names.len(),
            units.len()
        ));
    }
    crate::answer::Answer::Failed(format!(
        "{} of unknown owner: {}",
        unknown.len(),
        named(&unknown)
    ))
}

/// The first of `items` apart by semicolons, and how many more.
fn named(items: &[String]) -> String {
    let mut said = items
        .iter()
        .take(NAMED)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join("; ");
    if items.len() > NAMED {
        let _ = write!(said, "; and {} more", items.len() - NAMED);
    }
    said
}

/// The networks a TCP listener listens on an address of: of `declared`,
/// the networks -- each named as its link is -- whose address it takes. One
/// bound to a device is on that device's network alone; one at a wildcard
/// on every network (IPv6's alone, on those with an IPv6 address); one at
/// an address on the network whose link holds it; one at the loopback on
/// none.
fn reached<'a>(
    listener: &InetSocket,
    declared: &'a BTreeMap<String, BTreeSet<u16>>,
    facts: &Facts,
) -> Vec<&'a str> {
    let on = |network: &str| {
        facts
            .links
            .iter()
            .find(|(_, name)| *name == network)
            .map(|(index, _)| *index)
    };
    let holds = |network: &str, wanted: &dyn Fn(IpAddr) -> bool| {
        on(network).is_some_and(|index| {
            facts
                .addresses
                .iter()
                .any(|(address, link)| *link == index && wanted(*address))
        })
    };
    let bound = listener.local.ip().to_canonical();
    declared
        .keys()
        .map(String::as_str)
        .filter(|network| {
            if listener.device != 0 && on(network) != Some(listener.device) {
                return false;
            }
            match bound {
                IpAddr::V6(any) if any.is_unspecified() && listener.v6only => {
                    holds(network, &|address| address.is_ipv6())
                }
                any if any.is_unspecified() => true,
                any if any.is_loopback() => false,
                address => holds(network, &|held| held.to_canonical() == address),
            }
        })
        .collect()
}

/// The networks of a machine a claim of its listeners says, each with the
/// TCP ports `openings` opens on it.
#[derive(Debug, PartialEq, Eq, Default)]
pub(crate) struct Networks {
    /// Those it serves (`provider`): the ones a listener on whose address
    /// the claim asks of.
    pub(crate) served: BTreeMap<String, BTreeSet<u16>>,
    /// Those it is on that somebody else runs (`consumer`): a listener at a
    /// wildcard is reached there too, and declared where one opens its
    /// port.
    pub(crate) joined: BTreeMap<String, BTreeSet<u16>>,
}

/// The networks and their TCP ports a claim declares: each network's
/// name, what the machine is on it -- a provider or a consumer -- and its
/// ports.
pub(crate) fn networks(declared: &[(String, NetworkRole, Vec<u16>)]) -> Networks {
    let mut networks = Networks::default();
    for (network, role, ports) in declared {
        let held = match role {
            NetworkRole::Provider => &mut networks.served,
            NetworkRole::Consumer => &mut networks.joined,
        };
        held.insert(network.clone(), ports.iter().copied().collect());
    }
    networks
}

/// The networks of `declared` a TCP listener outside the harness reaches,
/// apart: those that open its port -- a served one, or, where it reaches a
/// served one at all, one it is on that somebody else runs --, and the
/// served ones where the firewall alone keeps it out: it listens on their
/// address, and no opening lets a packet to its port in. None for every
/// other socket.
fn opened_and_kept_out<'a, 'r>(
    recorded: &'r Recorded,
    declared: &'a Networks,
    facts: &Facts,
) -> Option<(&'r InetSocket, Vec<&'a str>, Vec<&'a str>)> {
    let KernelSocket::Inet(Transport::Tcp, listener) = &recorded.socket else {
        return None;
    };
    if recorded.kind != Kind::Listener || matches!(recorded.owner, Owner::Harness(_)) {
        return None;
    }
    let port = listener.local.port();
    let opens = |networks: &BTreeMap<String, BTreeSet<u16>>, network: &str| {
        networks
            .get(network)
            .is_some_and(|ports| ports.contains(&port))
    };
    let served = reached(listener, &declared.served, facts);
    let reaches_served = !served.is_empty();
    let (mut on, out): (Vec<&str>, Vec<&str>) = served
        .into_iter()
        .partition(|network| opens(&declared.served, network));
    if reaches_served {
        on.extend(
            reached(listener, &declared.joined, facts)
                .into_iter()
                .filter(|network| opens(&declared.joined, network)),
        );
    }
    Some((listener, on, out))
}

/// The claim that every TCP listener outside the harness that listens on
/// an address of one of `declared`'s served networks is at a port declared
/// on a network it listens on. A listener at a wildcard reaches every
/// network the machine is on, served or not, and holds where one of them
/// opens its port -- SSH reached from the uplink alone, a page from the
/// internet --; each served network it reaches, where the firewall alone
/// keeps it out, is said with it (the coordinator's ruling on the review of
/// roadmap M3.170: a service bound to the networks it serves, which would
/// make the claim ask the port of every network reached, is roadmap
/// M3.284's).
pub(crate) fn declared(
    inventory: &Inventory,
    declared: &Networks,
    facts: &Facts,
) -> crate::answer::Answer {
    let mut held = Vec::new();
    let mut undeclared = Vec::new();
    for recorded in &inventory.sockets {
        let Some((listener, on, out)) = opened_and_kept_out(recorded, declared, facts) else {
            continue;
        };
        let local = listener.local;
        if on.is_empty() && out.is_empty() {
            continue;
        }
        if on.is_empty() {
            undeclared.push(format!(
                "{local} of {}, on {}, declared on none",
                recorded.owner.said(),
                out.join(",")
            ));
        } else if out.is_empty() {
            held.push(format!("tcp/{} on {}", local.port(), on.join(",")));
        } else {
            held.push(format!(
                "tcp/{} on {} (the firewall alone keeps it out of {})",
                local.port(),
                on.join(","),
                out.join(",")
            ));
        }
    }
    if undeclared.is_empty() {
        held.sort();
        held.dedup();
        return crate::answer::Answer::Measured(if held.is_empty() {
            "no TCP listener on a network's address".to_owned()
        } else {
            format!("each declared: {}", held.join(", "))
        });
    }
    crate::answer::Answer::Failed(format!(
        "{} TCP listener(s) on a network's address that openings do not declare: {}",
        undeclared.len(),
        named(&undeclared)
    ))
}

/// A listener as decision 0275's vocabulary keys it (`listen:`): an
/// internet socket by the machine's own namespace -- the one the daemon
/// reads --, its port, its address and the device it is bound to; a Unix
/// socket by its path, or by its abstract name and its type. None for a
/// socket that is no listener, and for one the vocabulary has no spelling
/// of: a name that is no text of its kind, a device the machine no longer
/// has, a type no listener has. Whether it shares its port
/// (`SO_REUSEADDR`, `SO_REUSEPORT`) the kernel's diagnostics do not say, so
/// a key says no sharing.
pub(crate) fn key(recorded: &Recorded, facts: &Facts) -> Option<Object> {
    let text = |bytes: &[u8]| std::str::from_utf8(bytes).ok().map(str::to_owned);
    let key = match (recorded.kind, &recorded.socket) {
        (Kind::Listener, KernelSocket::Inet(transport, inet)) => SocketKey::Inet(
            atomos_objects::InetSocket::new(
                NetworkNamespace::Host,
                Port {
                    transport: if *transport == Transport::Tcp {
                        atomos_objects::Transport::Tcp
                    } else {
                        atomos_objects::Transport::Udp
                    },
                    number: NonZeroU16::new(inet.local.port())?,
                },
                match inet.local.ip() {
                    IpAddr::V4(address) => Endpoint::ipv4(address),
                    IpAddr::V6(address) => Endpoint::ipv6(address, inet.v6only).ok()?,
                },
                match inet.device {
                    0 => None,
                    index => Some(DeviceName::read(facts.links.get(&index)?).ok()?),
                },
                Sharing::default(),
            )
            .ok()?,
        ),
        (
            Kind::Listener,
            KernelSocket::Unix(UnixSocket {
                name: Some(UnixName::Path(path)),
                ..
            }),
        ) => SocketKey::Unix(SocketPath::read(&text(path)?).ok()?),
        (
            Kind::Listener,
            KernelSocket::Unix(UnixSocket {
                kind,
                name: Some(UnixName::Abstract(name)),
                ..
            }),
        ) => SocketKey::Abstract {
            namespace: NetworkNamespace::Host,
            kind: match *kind {
                STREAM => UnixType::Stream,
                DATAGRAM => UnixType::Datagram,
                SEQPACKET => UnixType::SequencedPacket,
                _ => return None,
            },
            name: AbstractName::read(&text(name)?).ok()?,
        },
        _ => return None,
    };
    Some(Object::Listen(key))
}

/// A bus name of the system bus as decision 0275's vocabulary keys it
/// (`dbus:`); none for a name that is no well-known name.
fn bus_key(name: &str) -> Option<Object> {
    Some(Object::Dbus(DbusName {
        bus: Bus::System,
        name: atomos_objects::BusName::read(name).ok()?,
    }))
}

/// A key as a line says it: the object's one text, or `-` for none.
fn key_said(key: Option<Object>) -> String {
    key.map_or_else(|| "-".to_owned(), |key| key.to_string())
}

/// A socket in a few words: its family and transport, its local end, and
/// its remote end where it has one.
fn ends(socket: &KernelSocket) -> String {
    match socket {
        KernelSocket::Inet(transport, inet) => {
            let transport = match transport {
                Transport::Tcp => "tcp",
                Transport::Udp => "udp",
                Transport::Raw => "raw",
            };
            if inet.remote.port() == 0 && inet.remote.ip().is_unspecified() {
                format!("{transport} {}", inet.local)
            } else {
                format!("{transport} {} to {}", inet.local, inet.remote)
            }
        }
        KernelSocket::Unix(unix) => format!("unix {}", unix_name(unix)),
        KernelSocket::Packet(packet) => {
            format!(
                "packet protocol 0x{:04x} inode {}",
                packet.protocol, packet.inode
            )
        }
    }
}

/// A Unix socket's name as a line says it: a path, `@` and an abstract
/// name, or `-`, each byte that is no printable ASCII escaped.
fn unix_name(unix: &UnixSocket) -> String {
    let escaped = |bytes: &[u8]| -> String {
        bytes
            .iter()
            .map(|byte| {
                if byte.is_ascii_graphic() {
                    char::from(*byte).to_string()
                } else {
                    format!("\\x{byte:02x}")
                }
            })
            .collect()
    };
    match &unix.name {
        Some(UnixName::Path(path)) => escaped(path),
        Some(UnixName::Abstract(name)) => format!("@{}", escaped(name)),
        None => "-".to_owned(),
    }
}

/// The lines said of `inventory`, after `after`: a socket a line -- its
/// family and type, its kind, its local and remote ends, its state, the
/// device it is bound to, whether it takes IPv6 alone, its user, inode,
/// control group, holders, the served networks the firewall alone keeps a
/// TCP listener out of (of `networks`, the networks the machine is on and
/// the TCP ports opened on each), its key and owner --; then a bus name a
/// line.
pub(crate) fn lines(
    inventory: &Inventory,
    facts: &Facts,
    networks: &Networks,
    after: &str,
) -> Vec<String> {
    let mut lines = vec![format!("{SAID}after {after}")];
    let device = |index: u32| device_said(index, facts);
    for recorded in &inventory.sockets {
        let owner = recorded.owner.said();
        let line = match &recorded.socket {
            KernelSocket::Inet(transport, inet) => {
                let kept_out = opened_and_kept_out(recorded, networks, facts)
                    .map_or_else(Vec::new, |(_, _, out)| out);
                inet_line(*transport, inet, recorded, facts, &kept_out)
            }
            KernelSocket::Unix(unix) => format!(
                "{SAID}unix/{}\t{}\t{}\t{}\t{}\tuid={}\tinode={}\tholders={}\tkey={}\towner={owner}",
                match unix.kind {
                    STREAM => "stream",
                    DATAGRAM => "dgram",
                    SEQPACKET => "seqpacket",
                    _ => "other",
                },
                recorded.kind.word(),
                unix_name(unix),
                unix.peer
                    .map_or_else(|| "-".to_owned(), |peer| format!("peer={peer}")),
                diagnostics::state_name(unix.state),
                unix.uid
                    .map_or_else(|| "-".to_owned(), |uid| uid.to_string()),
                unix.inode,
                holders_said(&recorded.holders),
                key_said(key(recorded, facts)),
            ),
            KernelSocket::Packet(PacketSocket {
                kind,
                protocol,
                device: bound,
                uid,
                inode,
            }) => format!(
                "{SAID}packet/{}\t{}\tprotocol=0x{protocol:04x}\tdevice={}\tuid={}\tinode={inode}\tholders={}\towner={owner}",
                if *kind == RAW { "raw" } else { "dgram" },
                recorded.kind.word(),
                bound.map_or_else(
                    || "-".to_owned(),
                    |bound| if bound == 0 {
                        "any".to_owned()
                    } else {
                        device(bound)
                    }
                ),
                uid.map_or_else(|| "-".to_owned(), |uid| uid.to_string()),
                holders_said(&recorded.holders),
            ),
        };
        lines.push(line);
    }
    lines.extend(inventory.names.iter().map(|(name, owner)| {
        format!(
            "{SAID}bus\t{}\tpid={}\tkey={}\towner={}",
            name.name,
            name.pid
                .map_or_else(|| "-".to_owned(), |pid| pid.to_string()),
            key_said(bus_key(&name.name)),
            owner.said()
        )
    }));
    lines
}

/// A device by its index as a line says it: its link's name, its index
/// where the machine has no such link, `-` for none.
fn device_said(index: u32, facts: &Facts) -> String {
    match index {
        0 => "-".to_owned(),
        index => facts
            .links
            .get(&index)
            .cloned()
            .unwrap_or_else(|| index.to_string()),
    }
}

/// The processes holding a socket as a line says them: apart by commas,
/// the first [`NAMED`] and `+<n>` for the rest, `-` for none.
fn holders_said(pids: &[u32]) -> String {
    if pids.is_empty() {
        return "-".to_owned();
    }
    let mut said: Vec<String> = pids.iter().take(NAMED).map(u32::to_string).collect();
    if pids.len() > NAMED {
        said.push(format!("+{}", pids.len() - NAMED));
    }
    said.join(",")
}

/// An internet socket's line ([`lines`]).
fn inet_line(
    transport: Transport,
    inet: &InetSocket,
    recorded: &Recorded,
    facts: &Facts,
    kept_out: &[&str],
) -> String {
    let family = if inet.local.is_ipv4() {
        "inet"
    } else {
        "inet6"
    };
    let transport = match transport {
        Transport::Tcp => "tcp",
        Transport::Udp => "udp",
        Transport::Raw => "raw",
    };
    let group = inet.cgroup.map_or_else(
        || "-".to_owned(),
        |id| {
            facts
                .groups
                .get(&id)
                .cloned()
                .unwrap_or_else(|| format!("gone:{id}"))
        },
    );
    format!(
        "{SAID}{family}/{transport}\t{}\t{}\t{}\t{}\tdevice={}\tv6only={}\tuid={}\tinode={}\tgroup={group}\tholders={}\tkept-out={}\tkey={}\towner={}",
        recorded.kind.word(),
        inet.local,
        inet.remote,
        diagnostics::state_name(inet.state),
        device_said(inet.device, facts),
        if inet.v6only { "yes" } else { "no" },
        inet.uid,
        inet.inode,
        holders_said(&recorded.holders),
        if kept_out.is_empty() {
            "-".to_owned()
        } else {
            kept_out.join(",")
        },
        key_said(key(recorded, facts)),
        recorded.owner.said(),
    )
}

/// The tunnels a claim declares, by their UDP ports: an interface's module
/// and name, `wireguard/<network>` or `links/<name>`, at each.
pub(crate) fn tunnels(declared: &[(String, u16)]) -> BTreeMap<u16, String> {
    declared
        .iter()
        .map(|(interface, port)| (*port, interface.clone()))
        .collect()
}

/// `sockets-attributed`, of the tunnels `declared`, the machine read by
/// `read`.
fn attributed_read(
    declared: &[(String, u16)],
    read: impl Fn() -> Result<Facts, String>,
) -> crate::answer::Answer {
    match read() {
        Err(why) => crate::answer::Answer::Failed(why),
        Ok(facts) => attributed(&inventory(&facts, &tunnels(declared))),
    }
}

/// `listeners-declared`, of the networks `declared_on`, the machine read
/// by `read`.
fn declared_read(
    declared_on: &[(String, NetworkRole, Vec<u16>)],
    read: impl Fn() -> Result<Facts, String>,
) -> crate::answer::Answer {
    match read() {
        Err(why) => crate::answer::Answer::Failed(why),
        Ok(facts) => declared(
            &inventory(&facts, &BTreeMap::new()),
            &networks(declared_on),
            &facts,
        ),
    }
}

/// `sockets-attributed`, of the machine now: every socket and bus name has
/// an owner, the tunnels `declared` theirs.
pub(crate) fn about_attributed(declared: &[(String, u16)]) -> crate::answer::Answer {
    attributed_read(declared, machine::read)
}

/// `listeners-declared`, of the machine now: every TCP listener on a
/// network's address is at a port declared there.
pub(crate) fn about_declared(
    declared_on: &[(String, NetworkRole, Vec<u16>)],
) -> crate::answer::Answer {
    declared_read(declared_on, machine::read)
}

/// The serial line the harness reads the machine on, by the kernel's own
/// command line (`atomos_image_names::harness_tty`): the first serial port
/// where it names that one a console, a virtual machine's, and else the
/// second, which a test image names for the harness -- the machine's
/// console its screen there (archreview-r9 §8). The lines are written to
/// it, not to the daemon's console, so that they reach it whatever else
/// the machine's console is -- a kiosk's screen too (the coordinator's
/// ruling on the review of roadmap M3.170).
#[cfg(not(test))]
fn serial() -> std::path::PathBuf {
    std::path::PathBuf::from(atomos_image_names::harness_tty(
        &std::fs::read_to_string("/proc/cmdline").unwrap_or_default(),
    ))
}
/// The serial line of the daemon's own tests: none, so that they never
/// write to the host's.
#[cfg(test)]
fn serial() -> std::path::PathBuf {
    std::path::PathBuf::from("/nonexistent/ttyS0")
}

/// The longest a line is said, its newline apart: a serial console loses
/// what it loses a block at a time, and a line of a record never holds
/// more than one record's loss -- a longer one is cut, and says so.
const LINE: usize = 1024;

/// What a line cut at [`LINE`] ends with.
const CUT: &str = "\t[cut]";

/// `line` at most [`LINE`] bytes long: cut, at a character's edge, with
/// [`CUT`] where it was longer.
fn bounded(line: &str) -> String {
    if line.len() <= LINE {
        return line.to_owned();
    }
    format!(
        "{}{CUT}",
        &line[..line.floor_char_boundary(LINE - CUT.len())]
    )
}

/// Say every socket and bus name of the machine, after `after`, on the
/// serial line (docs/boot/testd.md, "What its sockets are"): what a run
/// keeps of what the machine held, whether its claims held or not -- the
/// tunnels attributed and the served networks' ports read as `claims`' own
/// claims of the sockets declare them. Where the line cannot be written,
/// why is said on the daemon's own console and journal.
pub(crate) fn said(after: &str, claims: &[Claim]) {
    said_to(after, claims, &serial());
}

/// What [`said`] does, the lines said on `serial`.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "a process's own record, appended a line at a time on the test machine's serial console: no state its next start reads (§5d rule 52)"
)]
fn said_to(after: &str, claims: &[Claim], serial: &std::path::Path) {
    let lines = said_of(after, claims, machine::read);
    if let Err(why) = said_on(&lines, || {
        // Appended: each line is opened anew, and goes after the last.
        std::fs::OpenOptions::new().append(true).open(serial)
    }) {
        eprintln!("{SAID}could not be said on {}: {why}", serial.display());
    }
}

/// Each of `lines` written to what `open` opens: a line a write, each
/// [`bounded`], so that another writer's line on the console -- the
/// kernel's, systemd's -- falls between two and never inside one.
fn said_on<W: std::io::Write>(
    lines: &[String],
    mut open: impl FnMut() -> Result<W, std::io::Error>,
) -> Result<(), String> {
    for line in lines {
        let mut bytes = bounded(line).into_bytes();
        bytes.push(b'\n');
        open()
            .and_then(|mut serial| std::io::Write::write_all(&mut serial, &bytes))
            .map_err(|error| atomos_error::said(&error))?;
    }
    Ok(())
}

/// The tunnels and the networks `claims`' own claims of the sockets
/// declare: none where there is no such claim.
fn declared_by(claims: &[Claim]) -> (BTreeMap<u16, String>, Networks) {
    let mut declared = (BTreeMap::new(), Networks::default());
    for claim in claims {
        match &claim.check {
            Check::SocketsAttributed { tunnels: by } if declared.0.is_empty() => {
                declared.0 = tunnels(by);
            }
            Check::ListenersDeclared { networks: on } if declared.1 == Networks::default() => {
                declared.1 = networks(on);
            }
            _ => {}
        }
    }
    declared
}

/// The lines [`said`] says, the machine read by `read`.
fn said_of(after: &str, claims: &[Claim], read: impl Fn() -> Result<Facts, String>) -> Vec<String> {
    let (tunnels, networks) = declared_by(claims);
    match read() {
        Ok(facts) => lines(&inventory(&facts, &tunnels), &facts, &networks, after),
        Err(why) => vec![
            format!("{SAID}after {after}"),
            format!("{SAID}could not be read: {why}"),
        ],
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::SocketAddr;

    use atomos_netlink::diagnostics::{
        InetSocket, KernelSocket, PacketSocket, Transport, UnixName, UnixSocket,
    };
    use atomos_test_world::claim::{Check, Claim};

    use super::{
        BusName, Facts, Held, Holder, Inventory, Kind, Listening, Networks, Owner, Recorded,
        about_attributed, attributed, attributed_read, declared, declared_read, inventory, key,
        key_said, kind, lines, listeners_of, owner, said, said_of,
    };
    use crate::answer::Answer;

    /// The networks a `listeners-declared` claim with `fields` declares,
    /// read as its line is -- or why the reader refused it.
    fn networks(fields: &[&str]) -> Result<Networks, String> {
        match crate::program::tests::read("sockets:listeners", "listeners-declared", fields)?.check
        {
            Check::ListenersDeclared { networks } => Ok(super::networks(&networks)),
            other => Err(format!("read as {other:?}")),
        }
    }

    /// The tunnels a `sockets-attributed` claim with `fields` declares,
    /// read as its line is -- or why the reader refused it.
    fn tunnels(fields: &[&str]) -> Result<BTreeMap<u16, String>, String> {
        match crate::program::tests::read("sockets:attributed", "sockets-attributed", fields)?.check
        {
            Check::SocketsAttributed { tunnels } => Ok(super::tunnels(&tunnels)),
            other => Err(format!("read as {other:?}")),
        }
    }

    /// What a claim of the sockets of `kind` with `fields` says of the
    /// machine `read` reads: none where the line is no such claim.
    fn about_read(
        kind: &str,
        fields: &[&str],
        read: impl Fn() -> Result<Facts, String>,
    ) -> Option<Answer> {
        match crate::program::tests::read("sockets:any", kind, fields)
            .ok()?
            .check
        {
            Check::SocketsAttributed { tunnels } => Some(attributed_read(&tunnels, read)),
            Check::ListenersDeclared { networks } => Some(declared_read(&networks, read)),
            _ => None,
        }
    }

    /// The groups the tests' sockets are made in, by their inodes.
    const GROUPS: [(u64, &str); 8] = [
        (1, "/"),
        (2, "/system.slice"),
        (3, "/system.slice/sshd.service"),
        (4, "/init.scope"),
        (5, "/atomos-test.slice/atomos-testd.service"),
        (6, "/system.slice/kea.service/delegated"),
        (7, "/foreign"),
        (8, "/system.slice/atomos-network-manager.service"),
    ];

    fn address(text: &str) -> SocketAddr {
        text.parse().expect("an address")
    }

    /// An internet socket of `transport` at `local`, in `state`, made in
    /// group `cgroup`, its inode `inode`.
    fn inet(
        transport: Transport,
        local: &str,
        state: u8,
        cgroup: Option<u64>,
        inode: u32,
    ) -> KernelSocket {
        let remote = if local.starts_with('[') {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        KernelSocket::Inet(
            transport,
            InetSocket {
                local: address(local),
                remote: address(remote),
                state,
                device: 0,
                v6only: false,
                cgroup,
                uid: 0,
                inode,
            },
        )
    }

    /// A Unix socket of `kind` named `name`, in `state`, its inode `inode`.
    fn unix(kind: u8, name: Option<UnixName>, state: u8, inode: u32) -> KernelSocket {
        KernelSocket::Unix(UnixSocket {
            kind,
            state,
            name,
            peer: None,
            uid: Some(0),
            inode,
        })
    }

    /// The facts of a machine of [`GROUPS`], whose processes hold sockets
    /// as `held` says -- a socket's inode, then its holders' pids and groups
    /// --, with `listening`.
    /// Verifies: M3.163. Technique: partition -- a listener in the abstract
    /// namespace of each Unix type and of none, and an IPv6 link-local
    /// listener on no device, which no machine binds. Oracle: the owned
    /// objects' spelling of a socket key (decision 0275).
    #[test]
    fn a_listener_is_keyed_by_its_unix_type_and_a_socket_no_kernel_binds_by_none() {
        let machine = facts(&[], &[]);
        let listener = |socket| Recorded {
            socket,
            kind: Kind::Listener,
            owner: Owner::Manager,
            holders: Vec::new(),
        };
        let abstract_of = |kind| {
            listener(KernelSocket::Unix(UnixSocket {
                kind,
                state: 10,
                name: Some(UnixName::Abstract(b"atomos/x".to_vec())),
                peer: None,
                uid: Some(0),
                inode: 80,
            }))
        };
        let keyed = |recorded: &Recorded| key_said(key(recorded, &machine));
        assert_eq!(
            [1, 2, 5, 3].map(|kind| keyed(&abstract_of(kind))),
            [
                "listen:abstract:host:stream:atomos/x",
                "listen:abstract:host:dgram:atomos/x",
                "listen:abstract:host:seqpacket:atomos/x",
                "-",
            ]
        );
        let link_local = listener(KernelSocket::Inet(
            Transport::Udp,
            InetSocket {
                local: "[fe80::1]:546".parse::<SocketAddr>().expect("an address"),
                remote: "[::]:0".parse::<SocketAddr>().expect("an address"),
                state: 7,
                device: 0,
                v6only: true,
                cgroup: None,
                uid: 0,
                inode: 81,
            },
        ));
        assert_eq!(keyed(&link_local), "-");
    }

    fn facts(held: &[(u32, &[(u32, &str)])], listening: &[(&str, &str)]) -> Facts {
        Facts {
            groups: GROUPS
                .iter()
                .map(|(id, path)| (*id, (*path).to_owned()))
                .collect(),
            holders: held
                .iter()
                .map(|(inode, holders)| {
                    (
                        *inode,
                        holders
                            .iter()
                            .map(|(pid, group)| Holder {
                                pid: *pid,
                                group: (*group).to_owned(),
                            })
                            .collect(),
                    )
                })
                .collect(),
            listening: listening
                .iter()
                .map(|(unit, address)| Listening {
                    unit: (*unit).to_owned(),
                    activates: vec![unit.replace(".socket", ".service")],
                    address: (*address).to_owned(),
                })
                .collect(),
            ephemeral: 32768..=60999,
            sockets: Vec::new(),
            processes: BTreeMap::new(),
            names: Vec::new(),
            links: BTreeMap::new(),
            addresses: Vec::new(),
        }
    }

    fn units(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn unknown(owner: &Owner) -> bool {
        matches!(owner, Owner::Unknown(_))
    }

    // Requirement: an internet socket is the unit's whose control group the
    // kernel says made it, and no one's where the group is no unit's
    // (roadmap M3.170; the module's rules 1 and 4). Technique:
    // partition of systemd's group layout (systemd.unit(5)). Oracle: the
    // unit that holds the group.
    #[test]
    fn an_internet_socket_is_the_unit_s_of_the_group_it_was_made_in() {
        let machine = facts(&[], &[]);
        let none = BTreeMap::new();
        let of = |group: u64| {
            owner(
                &inet(Transport::Tcp, "0.0.0.0:22", 10, Some(group), 9),
                &machine,
                &none,
            )
        };
        assert_eq!(of(3), Owner::Units(units(&["sshd.service"])));
        assert_eq!(
            of(6),
            Owner::Units(units(&["kea.service"])),
            "a group below its unit"
        );
        assert_eq!(of(5), Owner::Harness(units(&["atomos-testd.service"])));
        for group in [1, 2, 7] {
            let Owner::Unknown(why) = of(group) else {
                panic!("{group}: no unit's");
            };
            assert!(why.ends_with("which is no unit's"), "{why}");
        }
    }

    // Requirement: a socket PID 1 made or holds is its socket unit's, by
    // the unit's listen list, else the units' whose other processes hold
    // it, and otherwise the service manager's own (rule 3). Technique:
    // partition (an internet, a path and an abstract socket of a unit; the
    // wildcards of either family; one no unit lists; an accepted
    // connection).
    // Oracle: systemd.socket(5): a socket unit's `Listen*=` addresses.
    #[test]
    fn pid_1_s_socket_is_its_socket_unit_s_by_the_listen_list_or_the_manager_s_own() {
        let machine = facts(
            &[
                (
                    20,
                    &[(1, "/init.scope"), (300, "/system.slice/dbus.service")],
                ),
                (21, &[(1, "/init.scope")]),
                (22, &[(1, "/init.scope")]),
                (
                    23,
                    &[
                        (1, "/init.scope"),
                        (400, "/system.slice/system-sshd.slice/sshd@1.service"),
                    ],
                ),
                (24, &[(401, "/foreign")]),
            ],
            &[
                ("sshd.socket", "[::]:22"),
                ("dbus.socket", "/run/dbus/system_bus_socket"),
                ("x.socket", "@atomos/x"),
                ("y.socket", "127.0.0.1:99"),
            ],
        );
        let none = BTreeMap::new();
        let activated = |socket: &str| Owner::Activated {
            socket: socket.to_owned(),
            activates: vec![socket.replace(".socket", ".service")],
        };
        let at = |local: &str| {
            owner(
                &inet(Transport::Tcp, local, 10, Some(4), 9),
                &machine,
                &none,
            )
        };
        assert_eq!(
            at("0.0.0.0:22"),
            activated("sshd.socket"),
            "either wildcard"
        );
        assert_eq!(at("[::]:22"), activated("sshd.socket"));
        assert_eq!(at("127.0.0.1:99"), activated("y.socket"));
        assert_eq!(
            at("127.0.0.1:22"),
            Owner::Manager,
            "an address no unit lists"
        );
        // A connection a socket unit accepted (`Accept=yes`) is made in
        // PID 1's group and at an address no list names: its service's
        // instance holds it; a holder of no unit names none.
        let accepted = |inode: u32| {
            owner(
                &inet(Transport::Tcp, "192.0.2.1:22", 1, Some(4), inode),
                &machine,
                &none,
            )
        };
        assert_eq!(accepted(23), Owner::Units(units(&["sshd@1.service"])));
        assert_eq!(accepted(24), Owner::Manager);
        let path = unix(
            1,
            Some(UnixName::Path(b"/run/dbus/system_bus_socket".to_vec())),
            10,
            20,
        );
        assert_eq!(owner(&path, &machine, &none), activated("dbus.socket"));
        let named = unix(1, Some(UnixName::Abstract(b"atomos/x".to_vec())), 10, 21);
        assert_eq!(owner(&named, &machine, &none), activated("x.socket"));
        let own = unix(
            1,
            Some(UnixName::Path(b"/run/systemd/private".to_vec())),
            10,
            22,
        );
        assert_eq!(owner(&own, &machine, &none), Owner::Manager);
        let unnamed = unix(1, None, 10, 22);
        assert_eq!(owner(&unnamed, &machine, &none), Owner::Manager);
        assert_eq!(Owner::Manager.said(), "manager init.scope");
        assert_eq!(
            activated("sshd.socket").said(),
            "socket sshd.socket activating sshd.service"
        );
        let lone = Owner::Activated {
            socket: "z.socket".to_owned(),
            activates: Vec::new(),
        };
        assert_eq!(lone.said(), "socket z.socket");
    }

    // Requirement: a Unix or packet socket, of which the kernel says no
    // group, is the units' whose processes hold it, the harness's where
    // they are all the test slice's (rules 2 and 4). Technique: partition
    // (one unit, two, the harness alone, the harness beside a unit, no
    // holder, a holder in no unit's group). Oracle: the holders' units.
    #[test]
    fn a_unix_or_packet_socket_is_the_units_whose_processes_hold_it() {
        let machine = facts(
            &[
                (
                    30,
                    &[
                        (7, "/system.slice/sshd.service"),
                        (8, "/system.slice/kea.service/delegated"),
                    ],
                ),
                (31, &[(9, "/atomos-test.slice/atomos-testd.service")]),
                (
                    32,
                    &[
                        (9, "/atomos-test.slice/atomos-testd.service"),
                        (7, "/system.slice/sshd.service"),
                    ],
                ),
                (33, &[(10, "/foreign")]),
            ],
            &[],
        );
        let none = BTreeMap::new();
        let of = |inode: u32| owner(&unix(2, None, 7, inode), &machine, &none);
        assert_eq!(
            of(30),
            Owner::Units(units(&["kea.service", "sshd.service"]))
        );
        assert_eq!(of(31), Owner::Harness(units(&["atomos-testd.service"])));
        assert_eq!(
            of(32),
            Owner::Units(units(&["atomos-testd.service", "sshd.service"]))
        );
        assert_eq!(of(34), Owner::Unknown("held by no process".to_owned()));
        assert_eq!(
            of(33),
            Owner::Unknown("in the control group /foreign, which is no unit's".to_owned())
        );
        let packet = KernelSocket::Packet(PacketSocket {
            kind: 3,
            protocol: 3,
            device: Some(2),
            uid: Some(0),
            inode: 30,
        });
        assert_eq!(
            owner(&packet, &machine, &none),
            Owner::Units(units(&["kea.service", "sshd.service"]))
        );
        assert_eq!(
            Owner::Units(units(&["a.service", "b.service"])).said(),
            "unit a.service,b.service"
        );
        assert_eq!(
            Owner::Harness(units(&["t.service"])).said(),
            "harness t.service"
        );
    }

    // Requirement: a connection the kernel keeps after its close is a
    // closed connection's, one being accepted its listener's; a socket the
    // kernel holds at a declared tunnel's port is that interface's, and one
    // made in a group that is gone is its holders' or no one's (rules 1 and
    // 5). Technique: state transition of a TCP connection's end
    // (tcp_states.h), and partition of a kernel socket's group. Oracle: the
    // module's rules.
    #[test]
    fn closed_accepted_and_kernel_made_sockets_are_owned_by_their_rules() {
        let machine = facts(&[(40, &[(7, "/system.slice/sshd.service")])], &[]);
        let tunnels = BTreeMap::from([(51820, "wireguard/vpn".to_owned())]);
        let of = |socket: KernelSocket| owner(&socket, &machine, &tunnels);
        assert_eq!(
            of(inet(Transport::Tcp, "192.0.2.1:22", 6, None, 0)),
            Owner::Closed
        );
        assert_eq!(
            of(inet(Transport::Tcp, "192.0.2.1:22", 5, Some(99), 0)),
            Owner::Closed,
            "orphaned"
        );
        assert_eq!(Owner::Closed.said(), "closed connection");
        // Held, a socket whose group is gone is its holders'; held by no
        // process, no one's.
        assert_eq!(
            of(inet(Transport::Tcp, "192.0.2.1:22", 1, Some(99), 40)),
            Owner::Units(units(&["sshd.service"]))
        );
        let Owner::Unknown(why) = of(inet(Transport::Udp, "0.0.0.0:4799", 7, Some(99), 41)) else {
            panic!("no one's");
        };
        assert!(
            why.contains("which is gone, and held by no process"),
            "{why}"
        );
        // At a declared tunnel's port, held by no process: the interface's,
        // whatever made it; held by a process, its group's.
        let tunnel = of(inet(Transport::Udp, "0.0.0.0:51820", 7, Some(99), 42));
        assert_eq!(tunnel, Owner::Interface("wireguard/vpn".to_owned()));
        assert_eq!(tunnel.said(), "interface wireguard/vpn");
        assert_eq!(
            of(inet(Transport::Udp, "0.0.0.0:51820", 7, Some(8), 40)),
            Owner::Units(units(&["atomos-network-manager.service"])),
            "held: no tunnel's socket, its group's"
        );
        assert_eq!(
            of(inet(Transport::Tcp, "0.0.0.0:51820", 10, Some(8), 43)),
            Owner::Units(units(&["atomos-network-manager.service"])),
            "TCP: no tunnel's"
        );
        // Of no group the kernel said: by its holders.
        assert_eq!(
            of(inet(Transport::Raw, "0.0.0.0:1", 7, None, 40)),
            Owner::Units(units(&["sshd.service"]))
        );

        // Being accepted: the listener's at its port that takes its
        // address; no listener, no one's.
        let mut listening = facts(&[], &[]);
        listening.sockets = vec![
            inet(Transport::Tcp, "0.0.0.0:22", 10, Some(3), 50),
            inet(Transport::Tcp, "192.0.2.1:22", 3, None, 0),
            inet(Transport::Tcp, "192.0.2.1:23", 12, None, 0),
        ];
        let found = inventory(&listening, &BTreeMap::new());
        assert_eq!(
            found.sockets[1].owner,
            Owner::Units(units(&["sshd.service"]))
        );
        assert!(unknown(&found.sockets[2].owner));
    }

    // Requirement: each socket's kind -- a listener, a client's socket on
    // an ephemeral port, a connection, a raw or a packet socket (roadmap
    // M3.170; the brief's kinds). Technique: partition, and boundary
    // at both ends of the ephemeral range. Oracle: the module's words.
    #[test]
    fn each_socket_is_of_its_kind() {
        let range = 32768..=60999;
        let of = |socket: KernelSocket| kind(&socket, &range);
        assert_eq!(
            of(inet(Transport::Tcp, "0.0.0.0:22", 10, None, 1)),
            Kind::Listener
        );
        assert_eq!(
            of(inet(Transport::Tcp, "0.0.0.0:22", 1, None, 1)),
            Kind::Connection
        );
        assert_eq!(
            of(inet(Transport::Udp, "0.0.0.0:32767", 7, None, 1)),
            Kind::Listener
        );
        assert_eq!(
            of(inet(Transport::Udp, "0.0.0.0:51820", 7, None, 1)),
            Kind::Listener,
            "bound and not connected, whatever its port"
        );
        // Connected: a client's at the ephemeral range's ends, a
        // connection just outside them.
        for (port, of_its_kind) in [
            (32767, Kind::Connection),
            (32768, Kind::Ephemeral),
            (60999, Kind::Ephemeral),
            (61000, Kind::Connection),
        ] {
            for transport in [Transport::Tcp, Transport::Udp] {
                assert_eq!(
                    of(inet(transport, &format!("192.0.2.1:{port}"), 1, None, 1)),
                    of_its_kind,
                    "{transport:?} {port}"
                );
            }
        }
        assert_eq!(
            of(inet(Transport::Raw, "0.0.0.0:112", 7, None, 1)),
            Kind::Raw
        );
        let path = || Some(UnixName::Path(b"/run/x".to_vec()));
        assert_eq!(of(unix(1, path(), 10, 1)), Kind::Listener);
        assert_eq!(
            of(unix(2, path(), 7, 1)),
            Kind::Listener,
            "a named datagram socket"
        );
        assert_eq!(of(unix(2, None, 7, 1)), Kind::Connection, "unnamed");
        let mut connected = unix(2, path(), 1, 1);
        if let KernelSocket::Unix(socket) = &mut connected {
            socket.peer = Some(2);
        }
        assert_eq!(of(connected), Kind::Connection);
        assert_eq!(of(unix(1, path(), 1, 1)), Kind::Connection);
        let packet = KernelSocket::Packet(PacketSocket {
            kind: 2,
            protocol: 0x0800,
            device: Some(0),
            uid: None,
            inode: 1,
        });
        assert_eq!(of(packet), Kind::Packet);
    }

    /// An inventory of `sockets`, each the owner given, and `names`.
    fn recorded(sockets: Vec<(KernelSocket, Owner)>, names: Vec<(BusName, Owner)>) -> Inventory {
        Inventory {
            sockets: sockets
                .into_iter()
                .map(|(socket, owner)| Recorded {
                    kind: kind(&socket, &(32768..=60999)),
                    socket,
                    owner,
                    holders: Vec::new(),
                })
                .collect(),
            names,
        }
    }

    // Requirement: the claim that every socket and bus name has an owner
    // holds only where none is unknown, and names those that are (the
    // brief's first assertion). Technique: partition, and boundary at the
    // count of those named. Oracle: the module's words.
    #[test]
    fn every_socket_and_bus_name_owned_holds_and_one_unknown_fails_named() {
        let sshd = Owner::Units(units(&["sshd.service"]));
        let owned = recorded(
            vec![
                (
                    inet(Transport::Tcp, "0.0.0.0:22", 10, None, 1),
                    sshd.clone(),
                ),
                (
                    inet(Transport::Tcp, "0.0.0.0:23", 10, None, 2),
                    sshd.clone(),
                ),
            ],
            vec![(
                BusName {
                    name: "org.a".to_owned(),
                    pid: Some(1),
                },
                Owner::Manager,
            )],
        );
        assert_eq!(
            attributed(&owned),
            Answer::Measured("2 sockets and 1 bus names, each attributed: 1 owners".to_owned())
        );
        let gone = Owner::Unknown("held by no process".to_owned());
        let mut connection = inet(Transport::Tcp, "192.0.2.1:40000", 1, None, 7);
        if let KernelSocket::Inet(_, socket) = &mut connection {
            socket.remote = address("192.0.2.9:443");
        }
        let some = recorded(
            vec![
                (
                    inet(Transport::Udp, "0.0.0.0:4799", 7, None, 3),
                    gone.clone(),
                ),
                (inet(Transport::Tcp, "[::1]:9", 10, None, 4), sshd),
                (
                    unix(1, Some(UnixName::Path(b"/run/x".to_vec())), 10, 5),
                    gone.clone(),
                ),
                (
                    KernelSocket::Packet(PacketSocket {
                        kind: 3,
                        protocol: 3,
                        device: None,
                        uid: None,
                        inode: 6,
                    }),
                    gone.clone(),
                ),
                (connection, gone.clone()),
                (
                    inet(Transport::Raw, "0.0.0.0:112", 7, None, 8),
                    gone.clone(),
                ),
            ],
            vec![(
                BusName {
                    name: "org.b".to_owned(),
                    pid: None,
                },
                gone.clone(),
            )],
        );
        assert_eq!(
            attributed(&some),
            Answer::Failed(
                "6 of unknown owner: udp 0.0.0.0:4799 (unknown: held by no process); unix /run/x \
                 (unknown: held by no process); packet protocol 0x0003 inode 6 (unknown: held by \
                 no process); tcp 192.0.2.1:40000 to 192.0.2.9:443 (unknown: held by no process); \
                 raw 0.0.0.0:112 (unknown: held by no process); bus name org.b (unknown: held by \
                 no process)"
                    .to_owned()
            )
        );
        let many = recorded(
            (0..10)
                .map(|port| {
                    (
                        inet(Transport::Tcp, &format!("0.0.0.0:{port}"), 1, None, port),
                        gone.clone(),
                    )
                })
                .collect(),
            Vec::new(),
        );
        let Answer::Failed(said) = attributed(&many) else {
            panic!("failed");
        };
        assert!(
            said.starts_with("10 of unknown owner: tcp 0.0.0.0:0 ("),
            "{said}"
        );
        assert!(said.ends_with("; and 2 more"), "{said}");
    }

    // Requirement: every TCP listener outside the harness on an address of
    // a network is at a port `openings` declares on such a network (the
    // brief's second assertion), and one at a wildcard says each network it
    // reaches where the firewall alone keeps it out (the coordinator's
    // ruling on the review of roadmap M3.170). Technique: decision table of where a
    // listener is bound (wildcard of either family, IPv6's alone, an
    // address, the loopback, a device) against where its port is declared.
    // Oracle: ip(7) and ipv6(7): which addresses a bound socket takes.
    #[test]
    fn a_listener_on_a_network_s_address_is_held_to_the_ports_declared_there() {
        let mut machine = facts(&[], &[]);
        machine.links = BTreeMap::from([
            (1, "lo".to_owned()),
            (2, "lan".to_owned()),
            (3, "uplink".to_owned()),
        ]);
        machine.addresses = vec![
            ("127.0.0.1".parse().expect("an address"), 1),
            ("192.168.1.1".parse().expect("an address"), 2),
            ("10.0.0.2".parse().expect("an address"), 3),
            ("fe80::1".parse().expect("an address"), 3),
        ];
        let declared_on =
            networks(&["lan", "provider", "22,53", "uplink", "provider", "-"]).expect("networks");
        let sshd = Owner::Units(units(&["sshd.service"]));
        let judged = |sockets: Vec<KernelSocket>| {
            declared(
                &recorded(
                    sockets
                        .into_iter()
                        .map(|socket| (socket, sshd.clone()))
                        .collect(),
                    Vec::new(),
                ),
                &declared_on,
                &machine,
            )
        };
        let tcp = |local: &str| inet(Transport::Tcp, local, 10, None, 1);
        assert_eq!(
            judged(vec![
                tcp("0.0.0.0:22"),
                tcp("192.168.1.1:53"),
                tcp("127.0.0.1:8080"),
                tcp("[::1]:8080"),
                inet(Transport::Udp, "0.0.0.0:9", 7, None, 1),
                inet(Transport::Tcp, "10.0.0.2:44", 1, None, 1)
            ]),
            Answer::Measured(
                "each declared: tcp/22 on lan (the firewall alone keeps it out of uplink), \
                 tcp/53 on lan"
                    .to_owned()
            ),
            "a wildcard's port opened on one network it reaches holds, and the rest are said"
        );
        assert_eq!(
            judged(Vec::new()),
            Answer::Measured("no TCP listener on a network's address".to_owned())
        );
        // IPv6's alone at its wildcard: on the network with an IPv6 address
        // alone; at both families' wildcard, on every network.
        let mut only = tcp("[::]:80");
        if let KernelSocket::Inet(_, socket) = &mut only {
            socket.v6only = true;
        }
        assert_eq!(
            judged(vec![only, tcp("[::]:443"), tcp("10.0.0.2:8080"), tcp("[::ffff:192.168.1.1]:53")]),
            Answer::Failed(
                "3 TCP listener(s) on a network's address that openings do not declare: [::]:80 of \
                 unit sshd.service, on uplink, declared on none; [::]:443 of unit sshd.service, on \
                 lan,uplink, declared on none; 10.0.0.2:8080 of unit sshd.service, on uplink, \
                 declared on none"
                    .to_owned()
            )
        );
        // Bound to a device: on its network alone.
        let mut bound = tcp("0.0.0.0:22");
        if let KernelSocket::Inet(_, socket) = &mut bound {
            socket.device = 3;
        }
        let Answer::Failed(said) = judged(vec![bound]) else {
            panic!("undeclared on the uplink");
        };
        assert!(
            said.contains("0.0.0.0:22 of unit sshd.service, on uplink"),
            "{said}"
        );
        // The harness's own are not asked.
        let harness = declared(
            &recorded(
                vec![(
                    tcp("0.0.0.0:9999"),
                    Owner::Harness(units(&["atomos-testd.service"])),
                )],
                Vec::new(),
            ),
            &declared_on,
            &machine,
        );
        assert_eq!(
            harness,
            Answer::Measured("no TCP listener on a network's address".to_owned())
        );
    }

    // Requirement: a service reached from a network the machine is on that
    // somebody else runs -- SSH from the uplink alone, a page from the
    // internet -- listens at a wildcard, and so on the served networks'
    // addresses too, where the firewall alone keeps it out: it is declared
    // where it is reached from, and the served networks are said with it;
    // one at a port no network opens is undeclared still, and one on the
    // uplink's address alone is none of the claim's (roadmap M3.170, the
    // coordinator's ruling: a wildcard holds where a network it reaches
    // opens its port; the effect run of 2026-12-26 on a gateway whose page
    // is reachable from its uplink alone). Technique: decision table of the
    // network that opens the port (a served one, one somebody else runs,
    // none) against where the listener is bound (a wildcard, the uplink's
    // address). Oracle: openings as the build wrote them, and ip(7): a
    // socket at the wildcard takes every address of the machine.
    #[test]
    fn a_wildcard_listener_is_declared_where_a_network_it_is_on_opens_its_port() {
        let mut machine = facts(&[], &[]);
        machine.links = BTreeMap::from([(2, "lan".to_owned()), (3, "uplink".to_owned())]);
        machine.addresses = vec![
            ("192.168.1.1".parse().expect("an address"), 2),
            ("10.0.0.2".parse().expect("an address"), 3),
        ];
        let declared_on = networks(&["lan", "provider", "53", "uplink", "consumer", "22,8443"])
            .expect("networks");
        let judged = |sockets: &[&str]| {
            declared(
                &recorded(
                    sockets
                        .iter()
                        .map(|local| {
                            (
                                inet(Transport::Tcp, local, 10, None, 1),
                                Owner::Units(units(&["page.service"])),
                            )
                        })
                        .collect(),
                    Vec::new(),
                ),
                &declared_on,
                &machine,
            )
        };
        assert_eq!(
            judged(&["0.0.0.0:22", "0.0.0.0:8443", "0.0.0.0:53"]),
            Answer::Measured(
                "each declared: tcp/22 on uplink (the firewall alone keeps it out of lan), \
                 tcp/53 on lan, tcp/8443 on uplink (the firewall alone keeps it out of lan)"
                    .to_owned()
            )
        );
        assert_eq!(
            judged(&["0.0.0.0:9"]),
            Answer::Failed(
                "1 TCP listener(s) on a network's address that openings do not declare: \
                 0.0.0.0:9 of unit page.service, on lan, declared on none"
                    .to_owned()
            ),
            "a port no network opens, served or not"
        );
        assert_eq!(
            judged(&["10.0.0.2:8443", "10.0.0.2:9"]),
            Answer::Measured("no TCP listener on a network's address".to_owned()),
            "on the uplink's address alone: on no network the machine serves"
        );
    }

    // Requirement: the claims' fields are read as the build writes them:
    // a network, its role and its ports, triple after triple; an interface
    // and its port, pair after pair (docs/boot/testd.md). Technique:
    // partition (each role) and boundary. Oracle: the specification's
    // fields.
    #[test]
    fn the_claims_fields_are_read_as_written_or_refused() {
        assert_eq!(
            networks(&[
                "lan", "provider", "22,53", "dmz", "provider", "-", "uplink", "consumer", "22"
            ]),
            Ok(Networks {
                served: BTreeMap::from([
                    ("lan".to_owned(), BTreeSet::from([22, 53])),
                    ("dmz".to_owned(), BTreeSet::new()),
                ]),
                joined: BTreeMap::from([("uplink".to_owned(), BTreeSet::from([22]))]),
            })
        );
        assert_eq!(networks(&[]), Ok(Networks::default()));
        assert!(networks(&["lan", "-"]).is_err());
        assert!(networks(&["lan", "provider", "65536"]).is_err());
        assert!(networks(&["lan", "router", "22"]).is_err());
        assert_eq!(
            tunnels(&["wireguard/vpn", "51820", "links/b", "51821"]),
            Ok(BTreeMap::from([
                (51820, "wireguard/vpn".to_owned()),
                (51821, "links/b".to_owned()),
            ]))
        );
        assert!(tunnels(&["wireguard/vpn"]).is_err());
        assert!(tunnels(&["wireguard/vpn", "x"]).is_err());
    }

    // Requirement: every socket and bus name is said a line each, a
    // connected Unix socket too, and a TCP listener with the served
    // networks the firewall alone keeps it out of (docs/boot/testd.md,
    // "What its sockets are"; the review of roadmap M3.170, findings 2 and
    // 6). Technique: partition of the families and kinds. Oracle: the
    // specification's line format.
    #[test]
    fn every_socket_and_bus_name_is_said_a_line_each() {
        let mut machine = facts(&[(60, &[(7, "/system.slice/sshd.service")])], &[]);
        machine.links = BTreeMap::from([(2, "lan".to_owned())]);
        let mut tcp = inet(Transport::Tcp, "0.0.0.0:22", 10, Some(3), 60);
        if let KernelSocket::Inet(_, socket) = &mut tcp {
            socket.device = 2;
        }
        let mut six = inet(Transport::Udp, "[::]:5353", 7, Some(99), 61);
        if let KernelSocket::Inet(_, socket) = &mut six {
            socket.v6only = true;
            socket.device = 9;
        }
        let mut peer = unix(5, Some(UnixName::Abstract(b"a\x01".to_vec())), 1, 62);
        if let KernelSocket::Unix(socket) = &mut peer {
            socket.peer = Some(3);
            socket.uid = None;
        }
        let mut only = inet(Transport::Udp, "[::]:53", 7, Some(3), 71);
        if let KernelSocket::Inet(_, socket) = &mut only {
            socket.v6only = true;
        }
        let mut client = inet(Transport::Tcp, "192.0.2.1:40000", 1, Some(3), 72);
        if let KernelSocket::Inet(_, socket) = &mut client {
            socket.remote = address("192.0.2.9:22");
        }
        machine.sockets = vec![
            tcp,
            six,
            only,
            client,
            inet(Transport::Raw, "0.0.0.0:112", 7, None, 63),
            unix(1, Some(UnixName::Path(b"/run/x".to_vec())), 10, 60),
            unix(1, Some(UnixName::Abstract(b"atomos/x".to_vec())), 10, 73),
            unix(2, Some(UnixName::Abstract(b"a\x01".to_vec())), 7, 68),
            unix(5, None, 10, 69),
            unix(9, None, 10, 70),
            peer,
            unix(2, None, 1, 64),
            unix(9, None, 1, 64),
            KernelSocket::Packet(PacketSocket {
                kind: 3,
                protocol: 0x0003,
                device: Some(0),
                uid: Some(0),
                inode: 65,
            }),
            KernelSocket::Packet(PacketSocket {
                kind: 2,
                protocol: 0x0800,
                device: Some(2),
                uid: None,
                inode: 66,
            }),
            KernelSocket::Packet(PacketSocket {
                kind: 2,
                protocol: 0x0806,
                device: None,
                uid: None,
                inode: 67,
            }),
        ];
        machine.processes = BTreeMap::from([(7, "/system.slice/sshd.service".to_owned())]);
        machine.names = vec![
            BusName {
                name: "org.a".to_owned(),
                pid: Some(7),
            },
            BusName {
                // A name the vocabulary has no spelling of: an element
                // starts with a digit.
                name: "org.9b".to_owned(),
                pid: None,
            },
        ];
        let found = inventory(&machine, &BTreeMap::new());
        let served = networks(&["lan", "provider", "-"]).expect("networks");
        assert_eq!(
            lines(&found, &machine, &served, "the round"),
            [
                "SOCKET after the round",
                "SOCKET inet/tcp\tlistener\t0.0.0.0:22\t0.0.0.0:0\tLISTEN\tdevice=lan\tv6only=no\tuid=0\tinode=60\tgroup=/system.slice/sshd.service\tholders=7\tkept-out=lan\tkey=listen:inet:host:tcp/22:0.0.0.0;device=lan\towner=unit sshd.service",
                "SOCKET inet6/udp\tlistener\t[::]:5353\t[::]:0\tCLOSE\tdevice=9\tv6only=yes\tuid=0\tinode=61\tgroup=gone:99\tholders=-\tkept-out=-\tkey=-\towner=unknown: made in control group 99, which is gone, and held by no process",
                "SOCKET inet6/udp\tlistener\t[::]:53\t[::]:0\tCLOSE\tdevice=-\tv6only=yes\tuid=0\tinode=71\tgroup=/system.slice/sshd.service\tholders=-\tkept-out=-\tkey=listen:inet:host:udp/53:[::];v6only\towner=unit sshd.service",
                "SOCKET inet/tcp\tephemeral\t192.0.2.1:40000\t192.0.2.9:22\tESTABLISHED\tdevice=-\tv6only=no\tuid=0\tinode=72\tgroup=/system.slice/sshd.service\tholders=-\tkept-out=-\tkey=-\towner=unit sshd.service",
                "SOCKET inet/raw\traw\t0.0.0.0:112\t0.0.0.0:0\tCLOSE\tdevice=-\tv6only=no\tuid=0\tinode=63\tgroup=-\tholders=-\tkept-out=-\tkey=-\towner=unknown: held by no process",
                "SOCKET unix/stream\tlistener\t/run/x\t-\tLISTEN\tuid=0\tinode=60\tholders=7\tkey=listen:unix:/run/x\towner=unit sshd.service",
                "SOCKET unix/stream\tlistener\t@atomos/x\t-\tLISTEN\tuid=0\tinode=73\tholders=-\tkey=listen:abstract:host:stream:atomos/x\towner=unknown: held by no process",
                "SOCKET unix/dgram\tlistener\t@a\\x01\t-\tCLOSE\tuid=0\tinode=68\tholders=-\tkey=-\towner=unknown: held by no process",
                "SOCKET unix/seqpacket\tlistener\t-\t-\tLISTEN\tuid=0\tinode=69\tholders=-\tkey=-\towner=unknown: held by no process",
                "SOCKET unix/other\tlistener\t-\t-\tLISTEN\tuid=0\tinode=70\tholders=-\tkey=-\towner=unknown: held by no process",
                "SOCKET unix/seqpacket\tconnection\t@a\\x01\tpeer=3\tESTABLISHED\tuid=-\tinode=62\tholders=-\tkey=-\towner=unknown: held by no process",
                "SOCKET unix/dgram\tconnection\t-\t-\tESTABLISHED\tuid=0\tinode=64\tholders=-\tkey=-\towner=unknown: held by no process",
                "SOCKET unix/other\tconnection\t-\t-\tESTABLISHED\tuid=0\tinode=64\tholders=-\tkey=-\towner=unknown: held by no process",
                "SOCKET packet/raw\tpacket\tprotocol=0x0003\tdevice=any\tuid=0\tinode=65\tholders=-\towner=unknown: held by no process",
                "SOCKET packet/dgram\tpacket\tprotocol=0x0800\tdevice=lan\tuid=-\tinode=66\tholders=-\towner=unknown: held by no process",
                "SOCKET packet/dgram\tpacket\tprotocol=0x0806\tdevice=-\tuid=-\tinode=67\tholders=-\towner=unknown: held by no process",
                "SOCKET bus\torg.a\tpid=7\tkey=dbus:system:org.a\towner=unit sshd.service",
                "SOCKET bus\torg.9b\tpid=-\tkey=-\towner=unknown: its owner's process is not known",
            ]
        );
    }

    // Requirement: a bus name is the unit's whose process owns it, the
    // service manager's where that is PID 1, and no one's where the
    // process runs in no unit's group (the module's words). Technique:
    // partition. Oracle: the owners' groups.
    #[test]
    fn a_bus_name_is_the_unit_s_whose_process_owns_it() {
        let mut machine = facts(&[], &[]);
        machine.processes =
            BTreeMap::from([(1, "/init.scope".to_owned()), (7, "/foreign".to_owned())]);
        machine.names = vec![
            BusName {
                name: "org.freedesktop.systemd1".to_owned(),
                pid: Some(1),
            },
            BusName {
                name: "org.c".to_owned(),
                pid: Some(7),
            },
        ];
        let found = inventory(&machine, &BTreeMap::new());
        assert_eq!(found.names[0].1, Owner::Manager);
        assert!(unknown(&found.names[1].1));
    }

    // Requirement: an IPv6 listener takes what is sent to its own address,
    // and at IPv6's wildcard IPv6's every address and -- where it is not
    // IPv6's alone -- IPv4's too, which a connection being accepted is
    // matched to its listener by (the module's rule 5). Technique: decision
    // table over the bound address and `IPV6_V6ONLY`. Oracle: ipv6(7).
    #[test]
    fn an_ipv6_listener_takes_its_family_and_ipv4_where_it_is_not_ipv6_s_alone() {
        let listener = |local: &str, v6only: bool| InetSocket {
            local: address(local),
            remote: address("[::]:0"),
            state: 10,
            device: 0,
            v6only,
            cgroup: None,
            uid: 0,
            inode: 1,
        };
        let ip = |text: &str| text.parse::<std::net::IpAddr>().expect("an address");
        assert!(super::takes(&listener("[::]:22", false), ip("192.0.2.1")));
        assert!(!super::takes(&listener("[::]:22", true), ip("192.0.2.1")));
        assert!(super::takes(&listener("[::]:22", true), ip("2001:db8::1")));
        assert!(super::takes(
            &listener("[2001:db8::1]:22", true),
            ip("2001:db8::1")
        ));
        assert!(!super::takes(
            &listener("[2001:db8::1]:22", false),
            ip("2001:db8::2")
        ));
        assert!(
            super::takes(&listener("[::]:22", false), ip("::ffff:192.0.2.1")),
            "an IPv4 address mapped into IPv6, read as itself"
        );
    }

    // Requirement: each kind is said by its own word on a socket's line
    // (docs/boot/testd.md, "What its sockets are"). Technique: every value
    // of the enumeration. Oracle: the specification's words.
    #[test]
    fn each_kind_is_said_by_its_word() {
        assert_eq!(
            [
                Kind::Listener,
                Kind::Ephemeral,
                Kind::Connection,
                Kind::Raw,
                Kind::Packet
            ]
            .map(Kind::word),
            ["listener", "ephemeral", "connection", "raw", "packet"]
        );
    }

    // Requirement: the daemon answers the claims of the machine's sockets
    // as it answers every claim, by its one dispatch (`answer::about`); a
    // machine it cannot read fails them. Technique: scenario, on the
    // test's roots, which no machine has. Oracle: the claim fails.
    #[test]
    fn the_daemon_s_dispatch_answers_the_sockets_claims() {
        for kind in ["sockets-attributed", "listeners-declared"] {
            assert!(
                matches!(crate::answer::about(&claim(kind, &[])), Answer::Failed(_)),
                "{kind}"
            );
        }
    }

    /// A claim of `kind` with `fields`.
    fn claim(kind: &str, fields: &[&str]) -> Claim {
        crate::program::tests::claimed(&format!("sockets:{kind}"), kind, fields)
    }

    // Requirement: the two claims are answered from the machine read once
    // each time they are asked, and what could not be read fails them; the
    // inventory is said with the tunnels the claim declares (roadmap
    // M3.170). Technique: partition. Oracle: the module's words.
    #[test]
    fn the_claims_are_answered_from_the_machine_and_its_inventory_said() {
        let mut machine = facts(&[], &[]);
        machine.sockets = vec![inet(Transport::Udp, "0.0.0.0:51820", 7, Some(99), 70)];
        let read = || Ok(machine.clone());
        assert_eq!(
            about_read("sockets-attributed", &["wireguard/vpn", "51820"], read),
            Some(Answer::Measured(
                "1 sockets and 0 bus names, each attributed: 1 owners".to_owned()
            ))
        );
        assert!(matches!(
            about_read("sockets-attributed", &[], read),
            Some(Answer::Failed(_))
        ));
        // A line that is no such claim is refused where it is read.
        assert_eq!(about_read("sockets-attributed", &["x"], read), None);
        assert_eq!(
            about_read("listeners-declared", &["lan", "provider", "-"], read),
            Some(Answer::Measured(
                "no TCP listener on a network's address".to_owned()
            ))
        );
        assert_eq!(
            about_read("listeners-declared", &["lan", "provider", "-"], || Err(
                "refused".to_owned()
            )),
            Some(Answer::Failed("refused".to_owned()))
        );
        // The daemon's own tests read no machine.
        assert!(matches!(about_attributed(&[]), Answer::Failed(_)));

        let claims = [claim("sockets-attributed", &["wireguard/vpn", "51820"])];
        let lines = said_of("the round", &claims, read);
        assert!(
            lines[1].ends_with("owner=interface wireguard/vpn"),
            "{lines:?}"
        );
        assert_eq!(
            said_of("the round", &[], || Err("refused".to_owned())),
            [
                "SOCKET after the round",
                "SOCKET could not be read: refused"
            ]
        );

        // The daemon's own tests have no serial line: why is said instead.
        said("the round", &claims);
        // A serial line there: the lines are on it, the inventory's header
        // first.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let serial = directory.path().join("ttyS0");
        std::fs::write(&serial, "").expect("a line to say it on");
        super::said_to("the round", &claims, &serial);
        let written = std::fs::read_to_string(&serial).expect("said");
        assert_eq!(
            written.lines().collect::<Vec<_>>(),
            [
                "SOCKET after the round",
                "SOCKET could not be read: /nonexistent/sys/fs/cgroup: No such file or directory \
                 (os error 2)"
            ]
        );
    }

    // Requirement: the lines are said on the serial line a line a write,
    // each at most [`super::LINE`] bytes and a longer one cut and saying
    // so, so that a block the serial console loses is at most one record's
    // and another writer's line falls between two (the coordinator's ruling
    // on the review of roadmap M3.170). Technique: boundary (a line of
    // [`super::LINE`] bytes, one byte more) and error guessing (a line that
    // cannot be opened). Oracle: the bytes written.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's log or fixture appended: no state of a machine (§5d rule 52)"
    )]
    fn the_lines_are_written_a_line_a_write_each_bounded() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("serial");
        let whole = "x".repeat(super::LINE);
        let longer = "y".repeat(super::LINE + 1);
        let lines = ["SOCKET after the round".to_owned(), whole.clone(), longer];
        let mut opened = 0;
        super::said_on(&lines, || {
            opened += 1;
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
        })
        .expect("said");
        assert_eq!(opened, 3, "a line a write");
        let written = std::fs::read_to_string(&path).expect("written");
        let said: Vec<&str> = written.lines().collect();
        assert_eq!(said[..2], ["SOCKET after the round", whole.as_str()]);
        assert_eq!(said[2].len(), super::LINE);
        assert!(said[2].ends_with("y\t[cut]"), "{}", said[2]);
        let why = super::said_on(&lines, || {
            Err::<std::fs::File, _>(std::io::Error::from(std::io::ErrorKind::NotFound))
        })
        .expect_err("nowhere to say it");
        assert!(why.contains("not found"), "{why}");
        // Cut at a character's edge: a two-byte character is not split.
        let wide = format!("a{}", "\u{e9}".repeat(600));
        assert_eq!(super::bounded(&wide).len(), super::LINE - 1);
    }

    // Requirement: a socket's holders are said bounded: the first
    // [`super::NAMED`] and how many more (docs/boot/testd.md). Technique:
    // boundary. Oracle: the count.
    #[test]
    fn a_socket_s_holders_are_said_the_first_few_and_how_many_more() {
        let pids: Vec<u32> = (1..=10).collect();
        assert_eq!(super::holders_said(&pids[..8]), "1,2,3,4,5,6,7,8");
        assert_eq!(super::holders_said(&pids), "1,2,3,4,5,6,7,8,+2");
        assert_eq!(super::holders_said(&[]), "-");
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        // Requirement: a line longer than [`super::LINE`] keeps the longest
        // beginning of it that is whole characters and leaves room for
        // [`super::CUT`]; one within the bound is kept whole. Technique:
        // property, lines about as long as the bound ending in any
        // characters. Oracle: invariant.
        #[test]
        fn a_long_line_keeps_the_longest_whole_characters_before_its_mark(
            short in 0usize..8,
            tail in "\\PC{0,8}",
        ) {
            let line = format!("{}{tail}", "x".repeat(super::LINE - short));
            let made = super::bounded(&line);
            proptest::prop_assert!(made.len() <= super::LINE);
            if line.len() <= super::LINE {
                proptest::prop_assert_eq!(made, line);
            } else {
                let kept = made.strip_suffix(super::CUT).expect("the cut's mark");
                let room = super::LINE - super::CUT.len();
                proptest::prop_assert!(line.starts_with(kept));
                let next = line[kept.len()..].chars().next();
                proptest::prop_assert!(next.is_none_or(|next| kept.len() + next.len_utf8() > room));
            }
        }
    }

    /// Verifies: REQ-SERVICES-36. Technique: partition. Oracle: specification.
    /// A service listens where its own sockets listen and where its socket unit
    /// listens for it, and nowhere else (the module's rules 1 to 4): a TCP and
    /// a UDP listener of the unit's group, a connection of it, a listener of
    /// PID 1's that a socket unit holds for it, one of another unit's, one of
    /// the harness's and a Unix listener.
    #[test]
    fn a_unit_listens_where_its_own_sockets_and_its_socket_unit_s_listen_and_nowhere_else() {
        let mut machine = facts(&[], &[("greeter.socket", "[::]:8080")]);
        machine.sockets = vec![
            inet(Transport::Tcp, "0.0.0.0:22", super::LISTEN, Some(3), 70),
            inet(Transport::Udp, "0.0.0.0:5353", super::CLOSE, Some(3), 71),
            inet(Transport::Tcp, "10.0.0.1:22", 1, Some(3), 72),
            inet(Transport::Tcp, "[::]:8080", super::LISTEN, Some(4), 73),
            inet(Transport::Tcp, "0.0.0.0:67", super::LISTEN, Some(6), 74),
            inet(Transport::Tcp, "0.0.0.0:9", super::LISTEN, Some(5), 75),
            unix(
                1,
                Some(UnixName::Path(b"/run/sshd.sock".to_vec())),
                super::LISTEN,
                76,
            ),
        ];
        machine.holders.insert(
            76,
            vec![Holder {
                pid: 7,
                group: "/system.slice/sshd.service".to_owned(),
            }],
        );
        let recorded = inventory(&machine, &BTreeMap::new());
        let held = |port: &str, local: &str, by: Option<&str>| Held {
            port: port.to_owned(),
            local: address(local),
            by: by.map(str::to_owned),
        };
        // Its Unix listener is no port of the internet's.
        assert_eq!(
            listeners_of(&recorded, "sshd.service"),
            [
                held("tcp/22", "0.0.0.0:22", None),
                held("udp/5353", "0.0.0.0:5353", None),
            ]
        );
        assert_eq!(
            listeners_of(&recorded, "greeter.service"),
            [held("tcp/8080", "[::]:8080", Some("greeter.socket"))]
        );
        assert_eq!(
            listeners_of(&recorded, "kea.service"),
            [held("tcp/67", "0.0.0.0:67", None)]
        );
        assert_eq!(listeners_of(&recorded, "atomos-testd.service"), []);
        assert_eq!(listeners_of(&recorded, "nobody.service"), []);
    }
}
