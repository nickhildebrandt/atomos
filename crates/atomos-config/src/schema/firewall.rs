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
//! rule. An entry that names `groups`, `ports` or `rate` permits less than one
//! that does not; it cannot permit more.
//!
//! Groups exist, and are what a route's `groups` refers to. They name clients; they do not
//! grant anything by themselves.
//!
//! ## Three levels of limit
//!
//! A rate may sit on a route, on a group, or on a single client. They do not
//! interfere: **each counts independently and the strictest bites first.**
//! Nothing is summed, and a limit never widens anything — which is why three
//! levels of it do not reintroduce the precedence problem that one layer of
//! permissions exists to avoid.
//!
//! A group limit caps a group's traffic taken together; a client limit catches
//! one outlier inside that group.
//!
//! ## Each way on its own
//!
//! A rate holds each direction separately (Q-124): what the source network
//! sends -- `upload` -- and what comes back to it -- `download`. `rate` holds
//! both alike, the way a line is sold; `upload` and `download` hold them
//! apart, each a field of its own, and a way left out is not held at all. A group's and a client's
//! rate count what the routes narrowed to the group carry and nothing else,
//! one bucket each way however many routes those are.
//!
//! ## What a route may carry
//!
//! TCP and UDP. Everything else is forbidden in principle, including ICMP from
//! outside — there is no field for it.

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use super::networks::parse_octets;
use super::units::{Counted, Per, Rate};
use crate::error::Error;

/// The project's `firewall` block: what holds for the firewall of every
/// machine of it (decision 0092).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectFirewall {
    /// `false`: no machine of the project drops what the threat feeds list
    /// -- a build error until the project acknowledges
    /// `firewall-threat-protection-off`, a risk accepted. Absent or `true`,
    /// every machine that forwards for others drops it.
    #[serde(default)]
    pub threat_protection: Option<Spanned<bool>>,
}

impl ProjectFirewall {
    /// Whether every machine of the project that forwards for others drops
    /// what the threat feeds list: unless `threat_protection` says `false`.
    #[must_use]
    pub fn protects(&self) -> bool {
        self.threat_protection
            .as_ref()
            .is_none_or(|protection| protection.value)
    }
}

/// The whole firewall.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Firewall {
    /// Named sets of clients, each inside one network.
    #[serde(default)]
    pub client_groups: Vec<Group>,

    /// What is permitted. Everything else is denied.
    #[serde(default)]
    pub routes: Vec<Route>,
}

/// A named set of clients within one network.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    /// How routes refer to this set.
    pub name: Spanned<String>,

    /// The network these clients are on. A group does not span networks.
    pub network: Spanned<String>,

    /// The clients.
    pub clients: Vec<Client>,

    /// A limit on the group's traffic taken together, each way alike.
    #[serde(default)]
    pub rate: Option<Spanned<Rate>>,

    /// What the group may send, where it is held apart from what comes back.
    #[serde(default)]
    pub upload: Option<Spanned<Rate>>,

    /// What may come back to the group, held apart from what it sends.
    #[serde(default)]
    pub download: Option<Spanned<Rate>>,

    /// What each of its clients may have forwarded, where it is not what
    /// every client may (Q-156, Q-196).
    #[serde(default)]
    pub connections: Option<Spanned<Connections>>,
}

/// The connection table's size, which the image sets itself, and every
/// client's ceiling is a share of (measurement 0051).
pub const CONNECTION_TABLE: u32 = 131_072;

/// Every client's ceiling: forwarded connections at once, a sixteenth of
/// the table -- sixteen clients at it fill the table, and no one client can.
pub const CONCURRENT: u32 = CONNECTION_TABLE / 16;

/// Every client's ceiling: new forwarded connections a second.
pub const PER_SECOND: u32 = 256;

/// And at once, where a page opens a hundred of them together.
pub const AT_ONCE: u32 = 1_024;

/// What each client of a group may have forwarded instead of what every
/// client may: connections at once, new ones a second, or both.
#[derive(Debug, Deserialize)]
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

impl Connections {
    /// New forwarded connections each client may start a second, where
    /// `new` says so: a count a second, 1 to 65,535 -- what the firewall
    /// counts them over.
    #[must_use]
    pub fn new_a_second(&self) -> Option<u32> {
        let new = &self.new.as_ref()?.value;
        match new.counted() {
            Counted::Packets(count) if new.per() == Per::Second && count <= 65_535 => {
                u32::try_from(count).ok()
            }
            _ => None,
        }
    }
}

/// One client.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    /// The address.
    pub address: Spanned<String>,

    /// The hardware address, when it should also have to match.
    ///
    /// Only meaningful where the traffic has not been routed — that is, on the
    /// network the client is on. A group can only ever be used from its own
    /// network, so that holds by construction rather than by a check.
    #[serde(default)]
    pub mac: Option<Spanned<String>>,

    /// A limit on this client alone.
    ///
    /// The innermost of the three levels. A group limit caps the group's
    /// traffic together; this catches a single outlier inside it.
    #[serde(default)]
    pub rate: Option<Spanned<Rate>>,

    /// What this client may send, held apart from what comes back.
    #[serde(default)]
    pub upload: Option<Spanned<Rate>>,

    /// What may come back to this client, held apart from what it sends.
    #[serde(default)]
    pub download: Option<Spanned<Rate>>,
}

/// One permission.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// The source network.
    pub from: Spanned<String>,

    /// The destination network.
    pub to: Spanned<String>,

    /// Restrict the permission to these groups. Absent means the whole source
    /// network.
    #[serde(default)]
    pub client_groups: Vec<Spanned<String>>,

    /// Restrict the permission to these ports. Absent means any TCP or UDP
    /// port.
    #[serde(default)]
    pub ports: Vec<Spanned<String>>,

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

/// The three fields a rate is held by, on a route, a group or a client.
macro_rules! rated {
    ($($kind:ty),*) => {$(
        impl $kind {
            /// The rates it is held to, each way; `None` where it is held
            /// to none.
            #[must_use]
            pub fn rated(&self) -> Option<Rated<'_>> {
                let rated = Rated {
                    alike: self.rate.as_ref(),
                    upload: self.upload.as_ref(),
                    download: self.download.as_ref(),
                };
                (rated.alike.is_some() || rated.upload.is_some() || rated.download.is_some())
                    .then_some(rated)
            }
        }
    )*};
}
rated!(Route, Group, Client);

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
    pub fn tcp(number: u16) -> Self {
        Self {
            protocol: Protocol::Tcp,
            number,
        }
    }

    /// A UDP port.
    #[must_use]
    pub fn udp(number: u16) -> Self {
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

/// The set a group's clients are kept in, as the ruleset names it.
///
/// Every set the ruleset declares is named by whose it is and then by the
/// names involved, joined with dots — which no name in a configuration can
/// contain. Names joined with `_`, which group and network names may contain,
/// let two things the configuration keeps apart become one set: a group called
/// `ssh_office` and the rate limit on SSH from `office`, or a group `x_bound`
/// and the bound half of group `x`. nftables then refuses the whole ruleset.
#[must_use]
pub fn group_set(group: &str) -> String {
    format!("group.{group}")
}

/// The named limit a route entry's rate is one way, shared by every rule the
/// entry becomes (Q-095, Q-124): its pair, the groups it is narrowed to, which
/// tell it from the pair's other entries, and the way.
#[must_use]
pub fn route_limit(route: &Route, way: Way) -> String {
    let mut name = format!("route.{}.{}", route.from.value, route.to.value);
    if !route.client_groups.is_empty() {
        let mut groups: Vec<&str> = route
            .client_groups
            .iter()
            .map(|group| group.value.as_str())
            .collect();
        groups.sort_unstable();
        name.push_str(".for.");
        name.push_str(&groups.join("."));
    }
    name.push('.');
    name.push_str(way.word());
    fitted(name)
}

/// The named limit a group's rate is one way: one bucket for the group,
/// whichever of the routes narrowed to it the traffic takes (Q-124).
#[must_use]
pub fn group_limit(group: &str, way: Way) -> String {
    format!("group.{group}.{}", way.word())
}

/// The named limit a client's rate is one way, inside its group.
#[must_use]
pub fn client_limit(group: &str, ip: &str, way: Way) -> String {
    format!("client.{group}.{ip}.{}", way.word())
}

/// A name nftables takes: at most 255 characters. One longer makes it refuse
/// the whole ruleset, and a machine whose ruleset is refused boots with none
/// at all. A name that would be longer keeps its beginning, for whoever reads
/// the ruleset, and ends in a digest of the whole, which keeps two such names
/// apart.
fn fitted(name: String) -> String {
    if name.len() <= NFT_NAME {
        return name;
    }
    // FNV-1a: stable across builds and machines, and only ever asked to tell
    // apart names that already share their first two hundred characters.
    let digest = name.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    let kept = NFT_NAME - 1 - 16;
    format!("{}.{digest:016x}", &name[..kept])
}

/// The longest name nftables takes for a set or a named limit.
const NFT_NAME: usize = 255;

/// The set a group's clients bound to their hardware are kept in.
#[must_use]
pub fn bound_set(group: &str) -> String {
    format!("group.{group}.bound")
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

/// Six colon-separated hex octets, lowercase.
#[must_use]
pub fn parse_mac(value: &str) -> Option<[u8; 6]> {
    let mut octets = [0u8; 6];
    let mut parts = value.split(':');
    for octet in &mut octets {
        let part = parts.next()?;
        // Two digits each, as written: Rust's reading takes `+a` for `0a`,
        // and the address goes into Kea's file and the ruleset verbatim.
        if part.len() != 2
            || !part
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return None;
        }
        *octet = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(octets)
}

/// Check every group and route on its own terms.
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, firewall: &Firewall) -> Result<(), Error> {
    for group in &firewall.client_groups {
        validate_group_name(path, &group.name)?;
        for client in &group.clients {
            validate_address(path, &client.address)?;
            if let Some(mac) = &client.mac {
                validate_mac(path, mac)?;
            }
        }
        if let Some(rated) = group.rated() {
            validate_rated(path, rated, "firewall.client_groups")?;
        }
        if let Some(connections) = &group.connections {
            validate_connections(path, connections)?;
        }
        for client in &group.clients {
            if let Some(rated) = client.rated() {
                validate_rated(path, rated, "firewall.client_groups.clients")?;
            }
        }
    }
    for route in &firewall.routes {
        for port in &route.ports {
            validate_port(path, port)?;
        }
        if let Some(rated) = route.rated() {
            validate_rated(path, rated, "firewall.routes")?;
        }
    }
    Ok(())
}

fn validate_connections(path: &str, connections: &Spanned<Connections>) -> Result<(), Error> {
    let wrong = |field: &str, location, problem: &str, found: String| {
        Err(crate::error::Invalid {
            path: path.to_owned(),
            location,
            field: format!("firewall.client_groups.connections{field}"),
            problem: problem.to_owned(),
            expected: format!(
                "concurrent: 1 to {CONNECTION_TABLE}, the connection table's size; new: 1/s \
                 to 65535/s"
            ),
            found,
            remedy: format!(
                "every client has {CONCURRENT} at once and {PER_SECOND} new a second without \
                 this; a group says more, or less, for its clients"
            ),
        }
        .at())
    };
    let (concurrent, new) = (&connections.value.concurrent, &connections.value.new);
    if concurrent.is_none() && new.is_none() {
        return wrong(
            "",
            at(connections),
            "says nothing",
            "an empty map".to_owned(),
        );
    }
    if let Some(concurrent) = concurrent
        .as_ref()
        .filter(|n| !(1..=CONNECTION_TABLE).contains(&n.value))
    {
        return wrong(
            ".concurrent",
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
            ".new",
            at(new),
            "not a rate a client's new connections can be held to",
            new.value.to_string(),
        );
    }
    Ok(())
}

fn validate_group_name(path: &str, name: &Spanned<String>) -> Result<(), Error> {
    super::units::named(
        path,
        "firewall.client_groups.name",
        name,
        super::units::NAME,
        "is how a route refers to the group, and names its sets in the ruleset",
    )
}

fn validate_address(path: &str, ip: &Spanned<String>) -> Result<(), Error> {
    if parse_octets(&ip.value).is_some() {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(ip),
        field: "firewall.client_groups.clients.address".to_owned(),
        problem: "not an IPv4 address".to_owned(),
        expected: "four dotted octets, such as 192.168.10.50".to_owned(),
        found: format!("{:?}", ip.value),
        remedy: "a client is one address; a range belongs in the network's own definition"
            .to_owned(),
    }
    .at())
}

fn validate_mac(path: &str, mac: &Spanned<String>) -> Result<(), Error> {
    if parse_mac(&mac.value).is_some() {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(mac),
        field: "firewall.client_groups.clients.mac".to_owned(),
        problem: "not a hardware address".to_owned(),
        expected: "six lowercase hex octets separated by colons, such as aa:bb:cc:dd:ee:ff"
            .to_owned(),
        found: format!("{:?}", mac.value),
        remedy: "one spelling, so that two entries for one device cannot look different".to_owned(),
    }
    .at())
}

fn validate_port(path: &str, port: &Spanned<String>) -> Result<(), Error> {
    if parse_port(&port.value).is_some() {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(port),
        field: "firewall.routes.ports".to_owned(),
        problem: "not a port".to_owned(),
        expected: "tcp/<port> or udp/<port>, such as tcp/443".to_owned(),
        found: format!("{:?}", port.value),
        remedy: "TCP and UDP are the only protocols a route carries; there is no field for \
                 the others because they are not permitted"
            .to_owned(),
    }
    .at())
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
                location: at(alike),
                field: format!("{at_field}.rate"),
                note: "holds both ways alike".to_owned(),
            },
            related: vec![crate::error::Anchor {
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
            Counted::Bytes(_) if rate.value.per() == Per::Hour => {
                "a byte rate an hour, which the firewall cannot count: it counts bytes a second \
                 or a minute"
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
            remedy: "where several rates apply they count independently and the strictest bites \
                     first; they are not added together"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}
