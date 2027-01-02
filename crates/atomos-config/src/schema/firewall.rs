// SPDX-License-Identifier: Apache-2.0

//! Who may reach whom.
//!
//! **Everything not written is denied.** There is no field to change that,
//! because a firewall whose default is open is a firewall nobody can reason
//! about.
//!
//! ## One layer, on purpose
//!
//! The specification describes two: a network-to-network matrix as the upper
//! bound, with ACLs and security groups narrowing within it and never
//! widening. That property is what matters, and it is achieved more strongly
//! by having **one** layer than by having two with a precedence rule.
//!
//! Here, every entry in `routes` is a *permission* and nothing anywhere can
//! deny. So there is no precedence question to get wrong, nothing to reconcile
//! while debugging, and "narrow only" holds by construction rather than by
//! rule. An entry that names what it `carries`, or a `rate`, permits less
//! than one that does not; it cannot permit more.
//!
//! ## Networks, and nothing inside them
//!
//! A route is from one network to another, and that is the whole unit of
//! segmentation (the owner's decision of 2026-12-16): an address or a
//! hardware address inside a network is no boundary a firewall can hold,
//! since any client there may take it. A device is on the network its
//! 802.1X certificate or its port puts it on, at run time, and a class of
//! devices that needs other rules -- printers, cameras -- is a network of its
//! own. What every client may have forwarded is held all the same, by the
//! ceilings below, which the image sets for every client alike -- and a
//! network that needs another share for its clients says it for all of them
//! (`networks.connections`, roadmap M5.64).
//!
//! ## Three levels of limit
//!
//! A rate may sit on a route, on a network, and the ceilings on every
//! client. They do not interfere: **each counts on its own and the strictest
//! bites first.** Nothing is summed, and a limit never widens anything --
//! which is why several levels of it do not bring back the precedence
//! question one layer of permissions exists to avoid. A route's rate holds
//! what its entry carries; a network's, what every route from it carries
//! taken together, one bucket each way however many routes those are
//! (`networks.rate`, Q-124's successor).
//!
//! ## Each way on its own
//!
//! A rate holds each direction separately (Q-124): what the source network
//! sends -- `upload` -- and what comes back to it -- `download`. `rate` holds
//! both alike, the way a line is sold; `upload` and `download` hold them
//! apart, each a field of its own, and a way left out is not held at all.
//!
//! ## What a route may carry
//!
//! TCP and UDP. Everything else is forbidden in principle, including ICMP from
//! outside — there is no field for it.
//!
//! A route narrows what it carries by its use, never by port (Q-336, the
//! owner, 2026-12-10, confirmed by Q-479; the coordinator's answer (a) to
//! F-A1, D-20261222-2056-16; decision 0460): `carries: [web, mail]` names
//! families of atomos's one protocol catalogue
//! ([`crate::protocols::Family`]), and the route carries the ports their
//! protocols' servers answer on ([`crate::protocols::served`]) -- never a
//! port list beside it. Its
//! former `ports` is refused at its line ([`RoutePorts`]); nothing is
//! translated before 1.0 (decision 0082).

use std::num::NonZeroU16;

use atomos_objects::{Port as SocketPort, SocketKey, Transport};
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use super::networks::Network;
use super::removed::{ClientGroups, Removed, RoutePorts};
use super::units::{Counted, Per, Rate};
use crate::error::Error;
use crate::protocols::Family;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// The whole firewall.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Firewall {
    /// Named sets of clients inside a network: removed, and refused where
    /// written ([`ClientGroups`]).
    #[serde(default)]
    pub client_groups: Removed<ClientGroups>,

    /// What is permitted. Everything else is denied.
    #[serde(default)]
    pub routes: Vec<Route>,
}

impl Described for Firewall {
    const BLOCK: &'static Block = {
        let (client_groups, routes) = match None::<&Self> {
            Some(Self {
                client_groups,
                routes,
            }) => (Some(client_groups), Some(routes)),
            None => (None, None),
        };
        &Block {
            name: "Firewall",
            help: "The whole firewall.",
            closed: true,
            fields: &[
                Field::of(
                    client_groups,
                    "client_groups",
                    Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written -- atomos manages networks alone, \
                            and a device's network comes from its 802.1X certificate or its port \
                            (the owner's decision of 2026-12-16)",
                    ),
                    "Named sets of clients inside a network: removed, and refused where written \
                        (`ClientGroups`).",
                ),
                Field::of(
                    routes,
                    "routes",
                    Kind::List,
                    Absence::Nothing("nothing"),
                    "What is permitted. Everything else is denied.",
                ),
            ],
        }
    };
}

/// The connection table's size, which the image sets itself, and every
/// client's ceiling is a share of (measurement 0051).
pub const CONNECTION_TABLE: u32 = 131_072;

/// Where an image whose connection table is sized on the machine -- one
/// that carries other machines' connections, by a share of its memory
/// (measurement 0097) -- carries `atomos-connection-table`, which sizes it
/// at every start.
pub const TABLE_PROGRAM: &str = atomos_programs::CONNECTION_TABLE.path;

/// The unit that runs [`TABLE_PROGRAM`] at every start, before
/// `systemd-sysctl` and the ruleset: one name for the firewall module that
/// writes it and the exposure ceiling that holds it.
pub const TABLE_UNIT: &str = "atomos-connection-table.service";

/// The unit that loads the ruleset, which comes with the package: the unit
/// the firewall module enables and the network backend requires and starts
/// after, and the claims and the threat feeds' loader reload.
pub const RULESET_UNIT: &str = "nftables.service";

/// The one file the ruleset lives in: the firewall module writes it,
/// [`RULESET_UNIT`] loads it, a claim loads it again in a namespace of its
/// own, the coherence check knows it as the firewall's, and the Network
/// Manager's `ExplainPacket` reads it: `atomos-ruleset`'s, the crate of
/// what the file says.
pub const RULESET_FILE: &str = atomos_ruleset::FILE;

/// Every client's ceiling: forwarded connections at once, a sixteenth of
/// the table -- sixteen clients at it fill the table, and no one client can.
pub const CONCURRENT: u32 = CONNECTION_TABLE / 16;

/// Every client's ceiling: new forwarded connections a second.
pub const PER_SECOND: u32 = 256;

/// And at once, where a page opens a hundred of them together.
pub const AT_ONCE: u32 = 1_024;

/// The most new forwarded connections a second a network may hold each of
/// its clients to: what the firewall counts them over.
pub const MOST_A_SECOND: u32 = 65_535;

/// What each client of a network may have forwarded instead of what every
/// client may (Q-156's successor, roadmap M5.64): connections at once, new
/// ones a second, or both, each raised or lowered from the image's own.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connections {
    /// Forwarded connections each client may have at once.
    #[serde(default)]
    pub concurrent: Option<Spanned<u32>>,
    /// New forwarded connections each client may start, a rate a second;
    /// four times as many at once.
    #[serde(default)]
    pub new: Option<Spanned<Rate>>,
}

impl Described for Connections {
    const BLOCK: &'static Block = {
        let (concurrent, new) = match None::<&Self> {
            Some(Self { concurrent, new }) => (Some(concurrent), Some(new)),
            None => (None, None),
        };
        &Block {
            name: "Connections",
            help: "What each client of a network may have forwarded instead of what every client \
                may (Q-156's successor, roadmap M5.64): connections at once, new ones a second, or \
                both, each raised or lowered from the image's own.",
            closed: true,
            fields: &[
                Field::of(
                    concurrent,
                    "concurrent",
                    Kind::Standard,
                    Absence::Standard("8192, a sixteenth of the connection table"),
                    "Forwarded connections each client may have at once.",
                ),
                Field::of(
                    new,
                    "new",
                    Kind::Standard,
                    Absence::Standard("256/s, four seconds' worth at once"),
                    "New forwarded connections each client may start, a rate a second; four times \
                        as many at once.",
                ),
            ],
        }
    };
}

impl Connections {
    /// New forwarded connections each client may start a second, where
    /// `new` says so: a count a second, 1 to [`MOST_A_SECOND`] -- what the
    /// firewall counts them over.
    #[must_use]
    pub fn new_a_second(&self) -> Option<u32> {
        let new = &self.new.as_ref()?.value;
        match new.counted() {
            Counted::Packets(count) if new.per() == Per::Second => u32::try_from(count)
                .ok()
                .filter(|count| (1..=MOST_A_SECOND).contains(count)),
            _ => None,
        }
    }

    /// How many new ones a client may start at once: four seconds' worth,
    /// as the image's own [`AT_ONCE`] is of [`PER_SECOND`].
    #[must_use]
    pub fn at_once(per_second: u32) -> u32 {
        per_second.saturating_mul(AT_ONCE / PER_SECOND)
    }
}

/// One permission.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// The source network.
    pub from: Spanned<String>,

    /// The destination network.
    pub to: Spanned<String>,

    /// A narrowing to named clients of the source network: removed, and
    /// refused where written ([`ClientGroups`]).
    #[serde(default)]
    pub client_groups: Removed<ClientGroups>,

    /// What it carries, by the families of atomos's protocol catalogue it
    /// names -- `web`, `mail`, `calls`, `vpn` --: the ports the family's
    /// protocols' servers answer on ([`crate::protocols::served`]) and no
    /// others. Absent, every TCP and UDP port and an echo.
    #[serde(default)]
    pub carries: Vec<Spanned<Family>>,

    /// The port numbers it was narrowed to before it said what it carries:
    /// refused wherever it is written (Q-336, decision 0082).
    #[serde(default)]
    pub ports: Removed<RoutePorts>,

    /// A limit on this route as a whole, each way alike.
    #[serde(default)]
    pub rate: Option<Spanned<Rate>>,

    /// What the source network may send through this route, held apart.
    #[serde(default)]
    pub upload: Option<Spanned<Rate>>,

    /// What may come back to it through this route, held apart.
    #[serde(default)]
    pub download: Option<Spanned<Rate>>,
}

impl Described for Route {
    const BLOCK: &'static Block = {
        let (from, to, client_groups, carries, ports, rate, upload, download) = match None::<&Self>
        {
            Some(Self {
                from,
                to,
                client_groups,
                carries,
                ports,
                rate,
                upload,
                download,
            }) => (
                Some(from),
                Some(to),
                Some(client_groups),
                Some(carries),
                Some(ports),
                Some(rate),
                Some(upload),
                Some(download),
            ),
            None => (None, None, None, None, None, None, None, None),
        };
        &Block {
            name: "Route",
            help: "One permission.",
            closed: true,
            fields: &[
                Field::of(
                    from,
                    "from",
                    Kind::Fact,
                    Absence::Refused(
                        "where the route starts; a route from anywhere would open everything",
                    ),
                    "The source network.",
                ),
                Field::of(
                    to,
                    "to",
                    Kind::Fact,
                    Absence::Refused(
                        "where the route goes; a route to anywhere would open everything",
                    ),
                    "The destination network.",
                ),
                Field::of(
                    client_groups,
                    "client_groups",
                    Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written -- atomos manages networks alone, \
                            and a device's network comes from its 802.1X certificate or its port \
                            (the owner's decision of 2026-12-16)",
                    ),
                    "A narrowing to named clients of the source network: removed, and refused \
                        where written (`ClientGroups`).",
                ),
                Field::of(
                    carries,
                    "carries",
                    Kind::Narrowing,
                    Absence::Nothing("every TCP and UDP port, and an echo"),
                    "What it carries, by the families of atomos's protocol catalogue it names -- \
                        `web`, `mail`, `calls`, `vpn` --, the ports each family's servers answer \
                        on and no others. Absent, every TCP and UDP port and an echo.",
                ),
                Field::of(
                    ports,
                    "ports",
                    Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written -- a route carries what it is used \
                            for, by family, never a port (Q-336, decision 0082)",
                    ),
                    "The port numbers it was narrowed to before it said what it carries: refused \
                        wherever it is written (Q-336, decision 0082).",
                ),
                Field::of(
                    rate,
                    "rate",
                    Kind::Narrowing,
                    Absence::Nothing("none, not held"),
                    "A limit on this route as a whole, each way alike.",
                ),
                Field::of(
                    upload,
                    "upload",
                    Kind::Narrowing,
                    Absence::Nothing("none, not held"),
                    "What the source network may send through this route, held apart.",
                ),
                Field::of(
                    download,
                    "download",
                    Kind::Narrowing,
                    Absence::Nothing("none, not held"),
                    "What may come back to it through this route, held apart.",
                ),
            ],
        }
    };
}

impl Route {
    /// The rates it is held to, each way; `None` where it is held to none.
    #[must_use]
    pub fn rated(&self) -> Option<Rated<'_>> {
        Rated::of(
            self.rate.as_ref(),
            self.upload.as_ref(),
            self.download.as_ref(),
        )
    }
}

/// How much may pass, each way (Q-124): `rate`, both ways alike -- the way a
/// line is sold -- or `upload` and `download`, each its own, and a way left
/// out is not held at all.
#[derive(Debug, Clone, Copy)]
pub struct Rated<'a> {
    /// Both ways alike.
    pub alike: Option<&'a Spanned<Rate>>,
    /// What the source network sends.
    pub upload: Option<&'a Spanned<Rate>>,
    /// What comes back to it.
    pub download: Option<&'a Spanned<Rate>>,
}

/// A way traffic crosses, as a rate holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Way {
    /// What comes back to the source network: the replies, `download`.
    Ingress,
    /// What the source network sends: the route's own direction, `upload`.
    Egress,
}

impl Way {
    /// Both, in the order the ruleset writes them.
    pub const BOTH: [Self; 2] = [Self::Egress, Self::Ingress];

    /// The word the ruleset names its limits with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Ingress => "ingress",
            Self::Egress => "egress",
        }
    }
}

impl<'a> Rated<'a> {
    /// The three fields a rate is held by, on a route or on a network, as
    /// one; `None` where none of them is written.
    #[must_use]
    pub fn of(
        alike: Option<&'a Spanned<Rate>>,
        upload: Option<&'a Spanned<Rate>>,
        download: Option<&'a Spanned<Rate>>,
    ) -> Option<Self> {
        (alike.is_some() || upload.is_some() || download.is_some()).then_some(Self {
            alike,
            upload,
            download,
        })
    }

    /// The rate held one way, where one is.
    #[must_use]
    pub fn way(&self, way: Way) -> Option<&'a Spanned<Rate>> {
        self.alike.or(match way {
            Way::Egress => self.upload,
            Way::Ingress => self.download,
        })
    }

    /// The field that holds it one way, under `at` -- `firewall.routes`, say.
    #[must_use]
    pub fn field(&self, at: &str, way: Way) -> String {
        let field = match (self.alike, way) {
            (Some(_), _) => "rate",
            (None, Way::Egress) => "upload",
            (None, Way::Ingress) => "download",
        };
        format!("{at}.{field}")
    }
}

/// A port specification: a protocol and a port number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Port {
    /// `tcp` or `udp`. Nothing else exists here.
    pub protocol: Protocol,
    /// The port number.
    pub number: u16,
}

/// The two protocols a route may carry -- and the only two this machine
/// answers on: §12's "everything else is forbidden in principle" is kept by
/// there being no way to write anything else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

impl Protocol {
    /// Its word, as the configuration and nftables write it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

impl Port {
    /// A TCP port.
    #[must_use]
    pub const fn tcp(number: u16) -> Self {
        Self {
            protocol: Protocol::Tcp,
            number,
        }
    }

    /// A UDP port.
    #[must_use]
    pub const fn udp(number: u16) -> Self {
        Self {
            protocol: Protocol::Udp,
            number,
        }
    }

    /// As the configuration writes one: `tcp/443`.
    #[must_use]
    pub fn written(self) -> String {
        format!("{}/{}", self.protocol.word(), self.number)
    }

    /// Whether a program answering on `self` and one answering on `other`
    /// cannot both bind, each on every address the machine has, both
    /// families, as a port declared alone is bound (the services, the
    /// accesses and atomos's own openings say a port and nothing more): by
    /// the kernel's own rule, [`SocketKey::overlaps`] (roadmap M3.163).
    /// Port 0, which asks the kernel for any port, names no socket and
    /// overlaps none.
    #[must_use]
    pub fn overlaps(self, other: Self) -> bool {
        match (self.socket(), other.socket()) {
            (Some(socket), Some(another)) => socket.overlaps(&another),
            _ => false,
        }
    }

    /// The socket a program answering on the port on every address the
    /// machine has binds, where the port names one.
    pub(crate) fn socket(self) -> Option<SocketKey> {
        let transport = match self.protocol {
            Protocol::Tcp => Transport::Tcp,
            Protocol::Udp => Transport::Udp,
        };
        NonZeroU16::new(self.number)
            .map(|number| SocketKey::opened(SocketPort { transport, number }))
    }
}

/// `tcp/443`.
#[must_use]
pub fn parse_port(value: &str) -> Option<Port> {
    let (protocol, number) = value.split_once('/')?;
    let protocol = match protocol {
        "tcp" => Protocol::Tcp,
        "udp" => Protocol::Udp,
        _ => return None,
    };
    let number: u16 = super::networks::decimal(number)?;
    (number != 0).then_some(Port { protocol, number })
}

/// The named limit a route entry's rate is one way, shared by every rule the
/// entry becomes (Q-095, Q-124): its pair and the way.
///
/// Every set and named limit the ruleset declares is named by whose it is
/// and then by the names involved, joined with dots -- which no name in a
/// configuration can contain, so that two things the configuration keeps
/// apart never become one name, which nftables would refuse the whole
/// ruleset for. A network's name is at most fifteen characters, an
/// interface's, so the name stays far below the 255 nftables takes.
#[must_use]
pub fn route_limit(route: &Route, way: Way) -> String {
    format!(
        "route.{}.{}.{}",
        route.from.value,
        route.to.value,
        way.word()
    )
}

/// The named limit a network's rate is one way: one bucket for what every
/// route from the network carries, whichever of them the traffic takes
/// (Q-124's successor, roadmap M5.64).
#[must_use]
pub fn network_limit(network: &str, way: Way) -> String {
    format!("network.{network}.{}", way.word())
}

/// The set each client of a network whose clients are kept apart is counted
/// in where it sends another client what nothing lets through (Q-492): a
/// lateral-movement signal, for the risk analysis and the monitoring.
#[must_use]
pub fn peer_attempts_set(network: &str) -> String {
    format!("network.{network}.peer_attempts")
}

/// The set each client of a network that says its own ceilings has its
/// forwarded connections counted in.
#[must_use]
pub fn network_concurrent_set(network: &str) -> String {
    format!("network.{network}.concurrent")
}

/// The set each such client has its new forwarded connections counted in.
#[must_use]
pub fn network_new_set(network: &str) -> String {
    format!("network.{network}.new")
}

/// A rate as a named limit holds it, the way `nft list limit` prints one once
/// nftables has loaded it.
///
/// nftables keeps what it understood rather than what it was told: a byte rate
/// is put in the largest unit that divides it -- `1024KiB/s` comes back as
/// `1 mbytes` -- and a packet limit keeps the burst it defaults to, five
/// packets, without listing it. The ruleset is written in this form, so that
/// the file and the running ruleset say the same, and a claim about a limit
/// looks for this form, so that what it is matched against on the machine can
/// contain it.
#[must_use]
pub fn nft_named_limit(rate: &Rate) -> String {
    const KILO: u64 = 1024;
    let window = rate.per().word();
    let bytes = match rate.counted() {
        Counted::Packets(count) => return format!("rate over {count}/{window}"),
        Counted::Bytes(bytes) => bytes,
    };
    let (count, unit) = if bytes % (KILO * KILO) == 0 {
        (bytes / (KILO * KILO), "mbytes")
    } else if bytes % KILO == 0 {
        (bytes / KILO, "kbytes")
    } else {
        (bytes, "bytes")
    };
    format!("rate over {count} {unit}/{window}")
}

/// Check every route on its own terms, and every network's rate and
/// ceilings.
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, firewall: &Firewall, networks: &[Network]) -> Result<(), Error> {
    for route in &firewall.routes {
        if let Some(rated) = route.rated() {
            validate_rated(path, rated, "firewall.routes")?;
        }
    }
    for network in networks {
        if let Some(rated) = network.rated() {
            validate_rated(path, rated, "networks")?;
        }
        if let Some(connections) = &network.connections {
            validate_connections(path, connections)?;
        }
    }
    Ok(())
}

/// A network's ceilings, each one the firewall can hold: at once no more
/// than the connection table holds, new ones a count a second the firewall
/// counts over. A block written with nothing in it is refused before, as
/// every such block is.
fn validate_connections(path: &str, connections: &Spanned<Connections>) -> Result<(), Error> {
    let wrong = |field: &str, location, problem: &str, found: String| {
        Err(crate::error::Invalid {
            path: path.to_owned(),
            location,
            field: format!("networks.connections.{field}"),
            problem: problem.to_owned(),
            expected: format!(
                "concurrent: 1 to {CONNECTION_TABLE}, the connection table's size; new: 1/s \
                 to {MOST_A_SECOND}/s"
            ),
            found,
            remedy: format!(
                "every client has {CONCURRENT} at once and {PER_SECOND} new a second without \
                 this; a network says more, or less, for all of its clients"
            ),
        }
        .at())
    };
    let (concurrent, new) = (&connections.value.concurrent, &connections.value.new);
    if let Some(concurrent) = concurrent
        .as_ref()
        .filter(|n| !(1..=CONNECTION_TABLE).contains(&n.value))
    {
        return wrong(
            "concurrent",
            at(concurrent),
            "not a ceiling the connection table can hold",
            concurrent.value.to_string(),
        );
    }
    if let Some(new) = new
        .as_ref()
        .filter(|_| connections.value.new_a_second().is_none())
    {
        return wrong(
            "new",
            at(new),
            "not a rate a client's new connections can be held to",
            new.value.to_string(),
        );
    }
    Ok(())
}

/// One rate for both ways, or the ways apart -- never both, which would be
/// two answers to how much one way may carry -- and each a rate the target
/// can hold.
fn validate_rated(path: &str, rated: Rated<'_>, at_field: &str) -> Result<(), Error> {
    if let (Some(alike), Some(apart)) = (rated.alike, rated.upload.or(rated.download)) {
        return Err(crate::error::Contradiction {
            path: path.to_owned(),
            problem: "a rate held both ways alike and one way apart".to_owned(),
            primary: crate::error::Anchor {
                file: None,
                location: at(alike),
                field: format!("{at_field}.rate"),
                note: "holds both ways alike".to_owned(),
            },
            related: vec![crate::error::Anchor {
                file: None,
                location: at(apart),
                field: format!(
                    "{at_field}.{}",
                    if rated.upload.is_some() {
                        "upload"
                    } else {
                        "download"
                    }
                ),
                note: "and holds one of them again".to_owned(),
            }],
            remedy: "write `rate` for both ways alike, or `upload` and `download` for each its \
                     own"
            .to_owned(),
        }
        .at());
    }
    for way in Way::BOTH {
        let Some(rate) = rated.way(way) else { continue };
        let refused = match rate.value.counted() {
            Counted::Bytes(_) if rate.value.per() >= Per::Hour => {
                "a byte rate an hour or a day, which the firewall cannot count: it counts bytes \
                 a second or a minute"
            }
            Counted::Bytes(bytes) if bytes / (1 << 20) > u64::from(u32::MAX) => {
                "more bytes than the firewall can count"
            }
            Counted::Packets(count) if count > u64::from(u32::MAX) => {
                "more packets than the firewall can count"
            }
            _ => continue,
        };
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(rate),
            field: rated.field(at_field, way),
            problem: refused.to_owned(),
            expected: "packets a second, a minute or an hour -- 100/s, 1000/min -- or bytes a \
                       second or a minute -- 10MiB/s"
                .to_owned(),
            found: format!("{:?}", rate.value.to_string()),
            remedy: "a rate is one ceiling on what it holds, each way it holds: write it in a \
                     unit and over a window the firewall counts"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Port, Protocol};

    /// Verifies: REQ-RESOURCE-22, the port rules' premise (`a_port_is_one_thing_s`,
    /// `one_access_a_port`; roadmap M3.163, "with unchanged verdicts"): a
    /// port declared alone is bound on every address of both families, so
    /// two of them are refused together exactly where their protocols and
    /// numbers are one. Technique: exhaustive over a boundary set of ports
    /// of both protocols, port 0 among them. Oracle: specification (the
    /// premise; and bind(2): port 0 asks the kernel for any free port, so
    /// that it takes none another holds).
    #[test]
    fn two_ports_declared_alone_overlap_exactly_where_they_are_one_port() {
        let ports: Vec<Port> = [Protocol::Tcp, Protocol::Udp]
            .into_iter()
            .flat_map(|protocol| [0, 1, 53, 51820, 65535].map(|number| Port { protocol, number }))
            .collect();
        for one in &ports {
            for another in &ports {
                assert_eq!(
                    one.overlaps(*another),
                    one == another && one.number != 0,
                    "{} and {}",
                    one.written(),
                    another.written()
                );
            }
        }
    }
}
