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
//! rule. An entry that names `only`, `ports` or `rate` permits less than one
//! that does not; it cannot permit more.
//!
//! Groups exist, and are what `only` refers to. They name clients; they do not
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
//! sends -- `egress` -- and what comes back to it -- `ingress`. One rate holds
//! both alike, the way a line is sold; `{ ingress: …, egress: … }` holds them
//! apart, and a way left out is not held at all. A group's and a client's
//! rate count what the routes narrowed to the group carry and nothing else,
//! one bucket each way however many routes those are.
//!
//! ## What a route may carry
//!
//! TCP and UDP. Everything else is forbidden in principle, including ICMP from
//! outside — there is no field for it.

use std::fmt;

use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde_saphyr::Spanned;

use super::at;
use super::networks::parse_octets;
use crate::error::ConfigError;

/// The whole firewall.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Firewall {
    /// Named sets of clients, each inside one network.
    #[serde(default)]
    pub groups: Vec<Group>,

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

    /// A limit on the group's traffic taken together, each way.
    #[serde(default)]
    pub rate: Option<Spanned<Rated>>,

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
    /// New forwarded connections each client may start a second; four
    /// times as many at once.
    #[serde(default)]
    pub per_second: Option<Spanned<u32>>,
}

/// One client.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    /// The address.
    pub ip: Spanned<String>,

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
    pub rate: Option<Spanned<Rated>>,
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
    pub only: Vec<Spanned<String>>,

    /// Restrict the permission to these ports. Absent means any TCP or UDP
    /// port.
    #[serde(default)]
    pub ports: Vec<Spanned<String>>,

    /// A limit on this route as a whole, each way.
    #[serde(default)]
    pub rate: Option<Spanned<Rated>>,
}

/// How much may pass, each way (Q-124).
///
/// One rate holds both ways alike -- `rate: 1mbyte/second`, the way a line is
/// sold. A map holds them apart -- `rate: { ingress: 10mbyte/second, egress:
/// 1mbyte/second }` -- `ingress` what comes back to the source network and
/// `egress` what it sends, and a way left out is not held at all.
#[derive(Debug, Clone)]
pub enum Rated {
    /// The same rate each way.
    Alike(String),
    /// Each way its own rate, or none.
    Apart {
        /// What comes back to the source network.
        ingress: Option<Spanned<String>>,
        /// What the source network sends.
        egress: Option<Spanned<String>>,
    },
}

/// A way traffic crosses, as a rate holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Way {
    /// What comes back to the source network: the replies.
    Ingress,
    /// What the source network sends: the route's own direction.
    Egress,
}

impl Way {
    /// Both, in the order the ruleset writes them.
    pub const BOTH: [Self; 2] = [Self::Egress, Self::Ingress];

    /// The word for it, as the configuration and the ruleset write it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ingress => "ingress",
            Self::Egress => "egress",
        }
    }
}

impl Rated {
    /// The rate held one way, as written; `None` for a way not held.
    #[must_use]
    pub fn way(&self, way: Way) -> Option<&str> {
        match (self, way) {
            (Self::Alike(rate), _) => Some(rate),
            (Self::Apart { ingress, .. }, Way::Ingress) => {
                ingress.as_ref().map(|rate| rate.value.as_str())
            }
            (Self::Apart { egress, .. }, Way::Egress) => {
                egress.as_ref().map(|rate| rate.value.as_str())
            }
        }
    }
}

impl fmt::Display for Rated {
    /// As the configuration writes it, for a message that quotes it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Alike(rate) => formatter.write_str(rate),
            Self::Apart { .. } => {
                let ways: Vec<String> = Way::BOTH
                    .into_iter()
                    .rev()
                    .filter_map(|way| Some(format!("{}: {}", way.as_str(), self.way(way)?)))
                    .collect();
                write!(formatter, "{{ {} }}", ways.join(", "))
            }
        }
    }
}

impl<'de> Deserialize<'de> for Rated {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        /// A rate, or a map of the two ways: two shapes of one field, told
        /// apart by the shape rather than by a guess at the text.
        struct Shape;

        impl<'de> Visitor<'de> for Shape {
            type Value = Rated;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(
                    "a rate such as 1mbyte/second, or the two ways apart: { ingress: …, egress: … }",
                )
            }

            fn visit_str<E: de::Error>(self, rate: &str) -> Result<Rated, E> {
                Ok(Rated::Alike(rate.to_owned()))
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Rated, M::Error> {
                let (mut ingress, mut egress) = (None, None);
                while let Some(key) = map.next_key::<String>()? {
                    let slot = match key.as_str() {
                        "ingress" => &mut ingress,
                        "egress" => &mut egress,
                        other => {
                            return Err(de::Error::unknown_field(other, &["ingress", "egress"]));
                        }
                    };
                    // A key given twice the reader refuses before it gets
                    // here.
                    *slot = Some(map.next_value::<Spanned<String>>()?);
                }
                Ok(Rated::Apart { ingress, egress })
            }
        }

        deserializer.deserialize_any(Shape)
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

/// How much may pass, and of what.
///
/// Two shapes, and the difference is one word: `100/minute` is a hundred
/// **packets** a minute, and `10mbyte/second` is ten megabytes a second. A
/// packet rate is what a firewall is good at and what stops something
/// shouting; a byte rate is what somebody means by "slow this guest network
/// down".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rate {
    /// The number in front of the unit.
    count: u32,
    /// What is being counted.
    counted: Counted,
    /// The window it is counted over.
    window: Window,
}

/// What a rate counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Counted {
    /// Packets, which is what a unit-less rate means.
    Packets,
    /// Bytes.
    Bytes,
    /// Kilobytes as nftables counts them: 1024 bytes.
    Kilobytes,
    /// Megabytes as nftables counts them: 1024 kilobytes.
    Megabytes,
}

/// The window a rate is counted over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Window {
    /// Per second.
    Second,
    /// Per minute.
    Minute,
    /// Per hour. Packets only — see [`parse_rate`].
    Hour,
}

/// `<count>[<byte unit>]/<window>`: `100/minute`, `10mbyte/second`.
///
/// Two limits are the target's rather than this project's, and they are
/// refused here so that they are refused where somebody can read the reason:
/// nftables has no unit above `mbyte`, and it counts bytes per second or
/// minute but not per hour.
#[must_use]
fn parse_rate(value: &str) -> Option<Rate> {
    let (amount, window) = value.split_once('/')?;

    let digits = amount
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(amount.len());
    let (count, unit) = amount.split_at(digits);
    let count: u32 = count.parse().ok()?;

    let counted = match unit {
        "" => Counted::Packets,
        "byte" => Counted::Bytes,
        "kbyte" => Counted::Kilobytes,
        "mbyte" => Counted::Megabytes,
        _ => return None,
    };
    let window = match window {
        "second" => Window::Second,
        "minute" => Window::Minute,
        // A byte rate per hour is not something the target can express, and a
        // rate this project quietly rewrote into something else would be a
        // number nobody could reason about.
        "hour" if counted == Counted::Packets => Window::Hour,
        _ => return None,
    };

    (count > 0).then_some(Rate {
        count,
        counted,
        window,
    })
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
    if !route.only.is_empty() {
        let mut groups: Vec<&str> = route
            .only
            .iter()
            .map(|group| group.value.as_str())
            .collect();
        groups.sort_unstable();
        name.push_str(".for.");
        name.push_str(&groups.join("."));
    }
    name.push('.');
    name.push_str(way.as_str());
    fitted(name)
}

/// The named limit a group's rate is one way: one bucket for the group,
/// whichever of the routes narrowed to it the traffic takes (Q-124).
#[must_use]
pub fn group_limit(group: &str, way: Way) -> String {
    format!("group.{group}.{}", way.as_str())
}

/// The named limit a client's rate is one way, inside its group.
#[must_use]
pub fn client_limit(group: &str, ip: &str, way: Way) -> String {
    format!("client.{group}.{ip}.{}", way.as_str())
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
/// is put in the largest unit that divides it — `1024kbyte` comes back as
/// `1 mbytes` — and a packet limit keeps the burst it defaults to, five
/// packets, without listing it. The ruleset is written in this form, so that
/// the file and the running ruleset say the same, and a claim about a limit
/// looks for this form, so that what it is matched against on the machine can
/// contain it. Level one accepted every rate; `None` only for one it did not.
#[must_use]
pub fn nft_named_limit(written: &str) -> Option<String> {
    const KILO: u64 = 1024;
    let rate = parse_rate(written)?;
    let window = match rate.window {
        Window::Second => "second",
        Window::Minute => "minute",
        Window::Hour => "hour",
    };
    let bytes = u64::from(rate.count)
        * match rate.counted {
            Counted::Packets => return Some(format!("rate over {}/{window}", rate.count)),
            Counted::Bytes => 1,
            Counted::Kilobytes => KILO,
            Counted::Megabytes => KILO * KILO,
        };
    let (count, unit) = if bytes % (KILO * KILO) == 0 {
        (bytes / (KILO * KILO), "mbytes")
    } else if bytes % KILO == 0 {
        (bytes / KILO, "kbytes")
    } else {
        (bytes, "bytes")
    };
    Some(format!("rate over {count} {unit}/{window}"))
}

/// Six colon-separated hex octets, lowercase.
#[must_use]
pub fn parse_mac(value: &str) -> Option<[u8; 6]> {
    let mut octets = [0u8; 6];
    let mut parts = value.split(':');
    for octet in &mut octets {
        let part = parts.next()?;
        // Two digits each, as written: Rust's reading takes `+a` for `0a`,
        // and the address goes into dnsmasq's file and the ruleset verbatim.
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
/// Returns the first [`ConfigError::Invalid`] found.
pub(super) fn validate(path: &str, firewall: &Firewall) -> Result<(), ConfigError> {
    for group in &firewall.groups {
        validate_group_name(path, &group.name)?;
        for client in &group.clients {
            validate_ip(path, &client.ip)?;
            if let Some(mac) = &client.mac {
                validate_mac(path, mac)?;
            }
        }
        if let Some(rate) = &group.rate {
            validate_rated(path, rate, "firewall.groups.rate")?;
        }
        if let Some(connections) = &group.connections {
            validate_connections(path, connections)?;
        }
        for client in &group.clients {
            if let Some(rate) = &client.rate {
                validate_rated(path, rate, "firewall.groups.clients.rate")?;
            }
        }
    }
    for route in &firewall.routes {
        for port in &route.ports {
            validate_port(path, port)?;
        }
        if let Some(rate) = &route.rate {
            validate_rated(path, rate, "firewall.routes.rate")?;
        }
    }
    Ok(())
}

fn validate_connections(path: &str, connections: &Spanned<Connections>) -> Result<(), ConfigError> {
    let wrong = |field: &str, location, problem: &str, found: String| {
        Err(crate::error::Invalid {
            path: path.to_owned(),
            location,
            field: format!("firewall.groups.connections{field}"),
            problem: problem.to_owned(),
            expected: format!(
                "concurrent: 1 to {CONNECTION_TABLE}, the connection table's size; per_second: 1 \
                 to 65535"
            ),
            found,
            remedy: format!(
                "every client has {CONCURRENT} at once and {PER_SECOND} new a second without \
                 this; a group says more, or less, for its clients"
            ),
        }
        .at())
    };
    let (concurrent, per_second) = (&connections.value.concurrent, &connections.value.per_second);
    if concurrent.is_none() && per_second.is_none() {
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
    if let Some(per_second) = per_second
        .as_ref()
        .filter(|n| !(1..=65_535).contains(&n.value))
    {
        return wrong(
            ".per_second",
            at(per_second),
            "not a rate a client's new connections can be held to",
            per_second.value.to_string(),
        );
    }
    Ok(())
}

fn validate_group_name(path: &str, name: &Spanned<String>) -> Result<(), ConfigError> {
    let value = &name.value;
    let ok = !value.is_empty()
        && value.len() <= 32
        && value.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if ok {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(name),
        field: "firewall.groups.name".to_owned(),
        problem: "not a usable group name".to_owned(),
        expected: "1 to 32 characters of a-z, 0-9 and underscore, starting with a letter"
            .to_owned(),
        found: format!("{value:?}"),
        remedy: "the name is how a route refers to the group".to_owned(),
    }
    .at())
}

fn validate_ip(path: &str, ip: &Spanned<String>) -> Result<(), ConfigError> {
    if parse_octets(&ip.value).is_some() {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(ip),
        field: "firewall.groups.clients.ip".to_owned(),
        problem: "not an IPv4 address".to_owned(),
        expected: "four dotted octets, such as 192.168.10.50".to_owned(),
        found: format!("{:?}", ip.value),
        remedy: "a client is one address; a range belongs in the network's own definition"
            .to_owned(),
    }
    .at())
}

fn validate_mac(path: &str, mac: &Spanned<String>) -> Result<(), ConfigError> {
    if parse_mac(&mac.value).is_some() {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(mac),
        field: "firewall.groups.clients.mac".to_owned(),
        problem: "not a hardware address".to_owned(),
        expected: "six lowercase hex octets separated by colons, such as aa:bb:cc:dd:ee:ff"
            .to_owned(),
        found: format!("{:?}", mac.value),
        remedy: "one spelling, so that two entries for one device cannot look different".to_owned(),
    }
    .at())
}

fn validate_port(path: &str, port: &Spanned<String>) -> Result<(), ConfigError> {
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

/// One rate for both ways, or each of the ways given apart -- and at least
/// one of them: a map that holds neither way limits nothing, and a limit
/// written down that does nothing is one somebody believes in.
fn validate_rated(path: &str, rated: &Spanned<Rated>, field: &str) -> Result<(), ConfigError> {
    match &rated.value {
        Rated::Alike(rate) => validate_rate(path, rate, at(rated), field),
        Rated::Apart {
            ingress: None,
            egress: None,
        } => Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(rated),
            field: field.to_owned(),
            problem: "a rate that holds neither way".to_owned(),
            expected: "ingress, egress or both, each a rate such as 10mbyte/second".to_owned(),
            found: "{}".to_owned(),
            remedy: "leave the rate out to hold nothing, or give the way it is to hold".to_owned(),
        }
        .at()),
        Rated::Apart { ingress, egress } => {
            for (way, rate) in [("ingress", ingress), ("egress", egress)] {
                if let Some(rate) = rate {
                    validate_rate(path, &rate.value, at(rate), &format!("{field}.{way}"))?;
                }
            }
            Ok(())
        }
    }
}

fn validate_rate(
    path: &str,
    rate: &str,
    location: crate::error::Location,
    field: &str,
) -> Result<(), ConfigError> {
    if parse_rate(rate).is_some() {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location,
        field: field.to_owned(),
        problem: "not a rate".to_owned(),
        expected: "a count and a window: 100/minute for packets, 10mbyte/second for bytes. \
                   The byte units are byte, kbyte and mbyte, and a byte rate is per second or \
                   per minute -- the target counts no further than that"
            .to_owned(),
        found: format!("{rate:?}"),
        remedy: "where several rates apply they count independently and the strictest bites \
                 first; they are not added together"
            .to_owned(),
    }
    .at())
}
