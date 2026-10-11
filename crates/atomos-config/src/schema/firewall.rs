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
//! ## What a route may carry
//!
//! TCP and UDP. Everything else is forbidden in principle, including ICMP from
//! outside — there is no field for it.

use serde::Deserialize;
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

    /// A limit on the group's traffic taken together.
    #[serde(default)]
    pub rate: Option<Spanned<String>>,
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
    pub rate: Option<Spanned<String>>,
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

    /// A limit on this route as a whole.
    #[serde(default)]
    pub rate: Option<Spanned<String>>,
}

/// A port specification: a protocol and a port number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Port {
    /// `tcp` or `udp`. Nothing else exists here.
    pub protocol: Protocol,
    /// The port number.
    pub number: u16,
}

/// The two protocols a route may carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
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
        let protocol = match self.protocol {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        };
        format!("{protocol}/{}", self.number)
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

/// The named limit a route entry's rate is, shared by every rule the entry
/// becomes (Q-095): its pair, and the groups it is narrowed to, which tell it
/// from the pair's other entries.
///
/// At most the 255 characters nftables takes for a name: one longer makes it
/// refuse the whole ruleset, and a machine whose ruleset is refused boots with
/// none at all. A name that would be longer keeps its beginning, for whoever
/// reads the ruleset, and ends in a digest of the whole, which keeps two such
/// names apart.
#[must_use]
pub fn route_limit(route: &Route) -> String {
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

/// A rate as a named limit holds it, the way `nft list limit` prints one: the
/// form [`nft_limit`] gives, less the keyword and the burst, which nftables
/// keeps for a named packet limit without listing it.
#[must_use]
pub fn nft_named_limit(written: &str) -> Option<String> {
    let inline = nft_limit(written)?;
    let rate = inline.strip_prefix("limit ").unwrap_or(&inline);
    Some(
        rate.strip_suffix(" burst 5 packets")
            .unwrap_or(rate)
            .to_owned(),
    )
}

/// The set a group's clients bound to their hardware are kept in.
#[must_use]
pub fn bound_set(group: &str) -> String {
    format!("group.{group}.bound")
}

/// A limit as `nft list ruleset` prints it once nftables has loaded it.
///
/// nftables keeps what it understood rather than what it was told: a packet
/// rate gets the burst it defaults to, five packets, and a byte rate is put in
/// the largest unit that divides it — `1024kbyte` comes back as `1 mbytes`. The
/// ruleset is written in this form, so that the file and the running ruleset
/// say the same, and a claim about a limit looks for this form, so that what
/// it is matched against on the machine can contain it. Level one accepted
/// every rate; `None` only for one it did not.
#[must_use]
pub fn nft_limit(written: &str) -> Option<String> {
    const KILO: u64 = 1024;
    let rate = parse_rate(written)?;
    let window = match rate.window {
        Window::Second => "second",
        Window::Minute => "minute",
        Window::Hour => "hour",
    };
    let bytes = u64::from(rate.count)
        * match rate.counted {
            Counted::Packets => {
                return Some(format!(
                    "limit rate over {}/{window} burst 5 packets",
                    rate.count
                ));
            }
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
    Some(format!("limit rate over {count} {unit}/{window}"))
}

/// Source addresses as `nft list ruleset` prints a match on them: one bare,
/// several as a set in ascending order. Every address is one level one
/// accepted; one that does not parse sorts first rather than being dropped.
#[must_use]
pub fn nft_saddr<'a>(addresses: impl IntoIterator<Item = &'a str>) -> String {
    let mut sorted: Vec<&str> = addresses.into_iter().collect();
    sorted.sort_by_key(|address| {
        crate::schema::networks::parse_octets(address).map(u32::from_be_bytes)
    });
    sorted.dedup();
    match sorted.as_slice() {
        [one] => format!("ip saddr {one}"),
        several => format!("ip saddr {{ {} }}", several.join(", ")),
    }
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
            validate_rate(path, rate, "firewall.groups.rate")?;
        }
        for client in &group.clients {
            if let Some(rate) = &client.rate {
                validate_rate(path, rate, "firewall.groups.clients.rate")?;
            }
        }
    }
    for route in &firewall.routes {
        for port in &route.ports {
            validate_port(path, port)?;
        }
        if let Some(rate) = &route.rate {
            validate_rate(path, rate, "firewall.routes.rate")?;
        }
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

fn validate_rate(path: &str, rate: &Spanned<String>, field: &str) -> Result<(), ConfigError> {
    if parse_rate(&rate.value).is_some() {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(rate),
        field: field.to_owned(),
        problem: "not a rate".to_owned(),
        expected: "a count and a window: 100/minute for packets, 10mbyte/second for bytes. \
                   The byte units are byte, kbyte and mbyte, and a byte rate is per second or \
                   per minute -- the target counts no further than that"
            .to_owned(),
        found: format!("{:?}", rate.value),
        remedy: "where several rates apply they count independently and the strictest bites \
                 first; they are not added together"
            .to_owned(),
    }
    .at())
}
