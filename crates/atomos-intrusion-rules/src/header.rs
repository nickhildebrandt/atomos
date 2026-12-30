// SPDX-License-Identifier: Apache-2.0

//! A rule's header (Suricata 8, "Rules Format"): its action, its
//! protocol, its source and destination -- addresses and ports -- and
//! its direction. Addresses and ports are read as the expressions the
//! documentation gives -- `any`, a value, a CIDR prefix, a port range, a
//! negation, a group `[...]` nested at will, a variable -- and held as the
//! one set they name: the fewest prefixes of each family, the fewest port
//! ranges, so that two spellings of one set are one normal form.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

use atomos_ip_address::{Family, Prefix, cover, number};

/// What a rule does when it matches. The carried set is ET Open's:
/// every enabled rule of the pinned set alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// `alert`: say the match.
    Alert,
}

/// The protocols of the carried set, each by its word in the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protocol {
    /// `ip`: every packet.
    Ip,
    /// `tcp`: TCP's packets and its stream.
    Tcp,
    /// `tcp-pkt`: TCP's packets alone.
    TcpPacket,
    /// `tcp-stream`: TCP's reassembled stream alone.
    TcpStream,
    /// `udp`.
    Udp,
    /// `icmp`: ICMP of both versions.
    Icmp,
    /// `http`: HTTP/1 or HTTP/2.
    Http,
    /// `http1`.
    Http1,
    /// `http2`.
    Http2,
    /// `dns`.
    Dns,
    /// `tls`, SSL among it.
    Tls,
    /// `smtp`.
    Smtp,
    /// `ftp`.
    Ftp,
    /// `ftp-data`: an FTP transfer's own connection.
    FtpData,
    /// `ssh`.
    Ssh,
    /// `smb`.
    Smb,
    /// `dcerpc`.
    Dcerpc,
    /// `rdp`.
    Rdp,
    /// `sip`.
    Sip,
    /// `telnet`.
    Telnet,
    /// `ike`.
    Ike,
    /// `snmp`.
    Snmp,
    /// `bittorrent-dht`.
    BittorrentDht,
}

/// Every protocol of the carried set.
const PROTOCOLS: [Protocol; 23] = [
    Protocol::Ip,
    Protocol::Tcp,
    Protocol::TcpPacket,
    Protocol::TcpStream,
    Protocol::Udp,
    Protocol::Icmp,
    Protocol::Http,
    Protocol::Http1,
    Protocol::Http2,
    Protocol::Dns,
    Protocol::Tls,
    Protocol::Smtp,
    Protocol::Ftp,
    Protocol::FtpData,
    Protocol::Ssh,
    Protocol::Smb,
    Protocol::Dcerpc,
    Protocol::Rdp,
    Protocol::Sip,
    Protocol::Telnet,
    Protocol::Ike,
    Protocol::Snmp,
    Protocol::BittorrentDht,
];

impl Protocol {
    /// The protocol a header's word names (lower case).
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        PROTOCOLS
            .into_iter()
            .find(|protocol| protocol.word() == word)
    }

    /// The protocol's word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::Tcp => "tcp",
            Self::TcpPacket => "tcp-pkt",
            Self::TcpStream => "tcp-stream",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
            Self::Http => "http",
            Self::Http1 => "http1",
            Self::Http2 => "http2",
            Self::Dns => "dns",
            Self::Tls => "tls",
            Self::Smtp => "smtp",
            Self::Ftp => "ftp",
            Self::FtpData => "ftp-data",
            Self::Ssh => "ssh",
            Self::Smb => "smb",
            Self::Dcerpc => "dcerpc",
            Self::Rdp => "rdp",
            Self::Sip => "sip",
            Self::Telnet => "telnet",
            Self::Ike => "ike",
            Self::Snmp => "snmp",
            Self::BittorrentDht => "bittorrent-dht",
        }
    }
}

impl Protocol {
    /// The application protocols whose transactions a rule of the
    /// protocol may inspect, as Suricata 8.0.9 holds them (the comparison
    /// lab): every one under a protocol of the network or the transport
    /// (`None`), none under `tcp-pkt`, either version under `http`,
    /// DCE/RPC's too under `smb`, which carries it, and otherwise its own.
    pub(crate) const fn admits(self) -> Option<&'static [Self]> {
        match self {
            Self::Ip | Self::Tcp | Self::TcpStream | Self::Udp | Self::Icmp => None,
            Self::TcpPacket => Some(&[]),
            Self::Http => Some(&[Self::Http1, Self::Http2]),
            Self::Http1 => Some(&[Self::Http1]),
            Self::Http2 => Some(&[Self::Http2]),
            Self::Smb => Some(&[Self::Smb, Self::Dcerpc]),
            Self::Dns => Some(&[Self::Dns]),
            Self::Tls => Some(&[Self::Tls]),
            Self::Smtp => Some(&[Self::Smtp]),
            Self::Ftp => Some(&[Self::Ftp]),
            Self::FtpData => Some(&[Self::FtpData]),
            Self::Ssh => Some(&[Self::Ssh]),
            Self::Dcerpc => Some(&[Self::Dcerpc]),
            Self::Rdp => Some(&[Self::Rdp]),
            Self::Sip => Some(&[Self::Sip]),
            Self::Telnet => Some(&[Self::Telnet]),
            Self::Ike => Some(&[Self::Ike]),
            Self::Snmp => Some(&[Self::Snmp]),
            Self::BittorrentDht => Some(&[Self::BittorrentDht]),
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// Which way a rule's header is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// `->`: from the source to the destination.
    Forward,
    /// `<>`: either way, as two rules, one each way.
    Either,
}

impl Direction {
    /// The direction an arrow names: `->` or `<>`.
    #[must_use]
    pub fn named(arrow: &str) -> Option<Self> {
        match arrow {
            "->" => Some(Self::Forward),
            "<>" => Some(Self::Either),
            _ => None,
        }
    }
}

impl fmt::Display for Direction {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Forward => "->",
            Self::Either => "<>",
        })
    }
}

/// The variables a rule's header names, each with the expression it
/// stands for -- `HOME_NET` and `EXTERNAL_NET` among the addresses,
/// `HTTP_PORTS` among the ports -- as the caller derives them; a variable
/// may name another.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Variables {
    /// The address groups, by name without the `$`.
    addresses: BTreeMap<String, String>,
    /// The port groups, by name without the `$`.
    ports: BTreeMap<String, String>,
}

impl Variables {
    /// No variable at all.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The table with the address group `name` standing for `expression`.
    #[must_use]
    pub fn address(mut self, name: &str, expression: &str) -> Self {
        self.addresses
            .insert(name.to_owned(), expression.to_owned());
        self
    }

    /// The table with the port group `name` standing for `expression`.
    #[must_use]
    pub fn port(mut self, name: &str, expression: &str) -> Self {
        self.ports.insert(name.to_owned(), expression.to_owned());
        self
    }

    /// The variables ET Open's headers name, as Suricata 8's own
    /// `suricata.yaml` gives them: the private ranges `HOME_NET`, every
    /// other address `EXTERNAL_NET`, each server group the home's, and the
    /// services' ports -- the table the census and the traffic generator
    /// read the pinned set against.
    #[must_use]
    pub fn suricata() -> Self {
        let mut variables = Self::new()
            .address("HOME_NET", "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]")
            .address("EXTERNAL_NET", "!$HOME_NET")
            .address("AIM_SERVERS", "$EXTERNAL_NET");
        for name in [
            "HTTP_SERVERS",
            "SMTP_SERVERS",
            "SQL_SERVERS",
            "DNS_SERVERS",
            "TELNET_SERVERS",
            "DC_SERVERS",
            "DNP3_SERVER",
            "DNP3_CLIENT",
            "MODBUS_CLIENT",
            "MODBUS_SERVER",
            "ENIP_CLIENT",
            "ENIP_SERVER",
        ] {
            variables = variables.address(name, "$HOME_NET");
        }
        for (name, ports) in [
            ("HTTP_PORTS", "80"),
            ("SHELLCODE_PORTS", "!80"),
            ("ORACLE_PORTS", "1521"),
            ("SSH_PORTS", "22"),
            ("DNP3_PORTS", "20000"),
            ("MODBUS_PORTS", "502"),
            ("FILE_DATA_PORTS", "[$HTTP_PORTS,110,143]"),
            ("FTP_PORTS", "21"),
            ("GENEVE_PORTS", "6081"),
            ("VXLAN_PORTS", "4789"),
            ("TEREDO_PORTS", "3544"),
        ] {
            variables = variables.port(name, ports);
        }
        variables
    }
}

/// How deep variables may name variables, and groups hold groups: past
/// it an expression is refused (a variable that names itself among
/// them).
const DEEPEST: usize = 16;

/// Why a header's expression is none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unread {
    /// The expression is malformed; the text says how.
    Malformed(String),
    /// A variable the table does not hold.
    Unresolved(String),
}

/// Ranges of numbers, each its first and last, sorted and apart: one
/// family's addresses, or ports.
type Ranges = Vec<(u128, u128)>;

/// `ranges` sorted and merged where they touch.
fn merged(mut ranges: Ranges) -> Ranges {
    ranges.sort_unstable();
    let mut out: Ranges = Vec::new();
    for (first, last) in ranges {
        match out.last_mut() {
            Some((_, end)) if first <= end.saturating_add(1) => *end = (*end).max(last),
            _ => out.push((first, last)),
        }
    }
    out
}

/// What of `0..=top` `ranges` (merged) leaves out.
fn complement(ranges: &Ranges, top: u128) -> Ranges {
    let mut out = Vec::new();
    let mut next = Some(0u128);
    for &(first, last) in ranges {
        if let Some(from) = next
            && first > from
        {
            out.push((from, first - 1));
        }
        next = last.checked_add(1);
    }
    if let Some(from) = next
        && from <= top
    {
        out.push((from, top));
    }
    out
}

/// What of `from` (merged) `taken` (merged) leaves.
fn without(from: &Ranges, taken: &Ranges, top: u128) -> Ranges {
    let kept = complement(taken, top);
    let mut out = Vec::new();
    for &(first, last) in from {
        for &(keep_first, keep_last) in &kept {
            let (low, high) = (first.max(keep_first), last.min(keep_last));
            if low <= high {
                out.push((low, high));
            }
        }
    }
    merged(out)
}

/// The items of a group's inside, split at its top-level commas.
fn items(inside: &str) -> Result<Vec<&str>, Unread> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    for (offset, byte) in inside.bytes().enumerate() {
        match byte {
            b'[' => depth += 1,
            b']' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                out.push(inside[start..offset].trim());
                start = offset + 1;
            }
            _ => {}
        }
    }
    out.push(inside[start..].trim());
    if out.iter().any(|item| item.is_empty()) {
        return Err(Unread::Malformed(format!(
            "[{inside}]: a group's items are separated by single commas"
        )));
    }
    Ok(out)
}

/// One kind of header expression: addresses or ports.
trait Domain {
    /// The sets an expression's value names: one range list per family
    /// (ports have one).
    type Set: Clone;
    /// Every value.
    fn every() -> Self::Set;
    /// The set of one value's text, not `any`, no group, no variable.
    fn value(text: &str) -> Result<Self::Set, Unread>;
    /// The union of `sets`, merged once: a group of n items costs one
    /// sort of their ranges, not one per item.
    fn union(sets: Vec<Self::Set>) -> Self::Set;
    /// What of `one` `other` leaves.
    fn minus(one: &Self::Set, other: &Self::Set) -> Self::Set;
    /// Whether the set holds nothing.
    fn is_empty(set: &Self::Set) -> bool;
    /// The variable `name`'s expression.
    fn variable<'a>(table: &'a Variables, name: &str) -> Option<&'a str>;
}

/// An expression of `D`, its variables resolved by `table`.
fn evaluate<D: Domain>(text: &str, table: &Variables, depth: usize) -> Result<D::Set, Unread> {
    let text = text.trim();
    if depth > DEEPEST {
        return Err(Unread::Malformed(format!(
            "{text}: variables and groups nest at most {DEEPEST} deep, a variable never in itself"
        )));
    }
    if let Some(rest) = text.strip_prefix('!') {
        let inner = evaluate::<D>(rest, table, depth + 1)?;
        return Ok(D::minus(&D::every(), &inner));
    }
    if let Some(inside) = text.strip_prefix('[') {
        let inside = inside
            .strip_suffix(']')
            .ok_or_else(|| Unread::Malformed(format!("{text}: a group ends with its ]")))?;
        let mut kept = Vec::new();
        let mut taken = Vec::new();
        for item in items(inside)? {
            if let Some(negated) = item.strip_prefix('!') {
                taken.push(evaluate::<D>(negated, table, depth + 1)?);
            } else {
                kept.push(evaluate::<D>(item, table, depth + 1)?);
            }
        }
        let kept = if kept.is_empty() {
            D::every()
        } else {
            D::union(kept)
        };
        return Ok(D::minus(&kept, &D::union(taken)));
    }
    if let Some(name) = text.strip_prefix('$') {
        let expression =
            D::variable(table, name).ok_or_else(|| Unread::Unresolved(name.to_owned()))?;
        return evaluate::<D>(expression, table, depth + 1);
    }
    if text == "any" {
        return Ok(D::every());
    }
    D::value(text)
}

/// The addresses a rule's header names: every address, or a set of
/// prefixes of either family, the fewest that hold it, in order.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Addresses {
    /// `any`: every address of both families.
    Any,
    /// The prefixes that hold the set and no other address.
    Prefixes(Vec<Prefix>),
}

/// The addresses' domain: one range list per family.
struct AddressDomain;

/// The largest IPv4 address as a number; IPv6's is `u128::MAX`.
const IPV4_TOP: u128 = 0xFFFF_FFFF;

impl Domain for AddressDomain {
    type Set = (Ranges, Ranges);

    fn every() -> Self::Set {
        (vec![(0, IPV4_TOP)], vec![(0, u128::MAX)])
    }

    fn value(text: &str) -> Result<Self::Set, Unread> {
        let prefix = match text.split_once('/') {
            Some(_) => text.parse::<Prefix>().map_err(|_| {
                Unread::Malformed(format!(
                    "{text} is no address prefix: write 192.0.2.0/24 or 2001:db8::/32"
                ))
            })?,
            None => Prefix::host(text.parse::<IpAddr>().map_err(|_| {
                Unread::Malformed(format!("{text} is no address, prefix, group or variable"))
            })?),
        };
        let network = prefix.network();
        let range = (number(network.address()), number(prefix.last()));
        Ok(if prefix.family() == Family::Ipv4 {
            (vec![range], Vec::new())
        } else {
            (Vec::new(), vec![range])
        })
    }

    fn union(sets: Vec<Self::Set>) -> Self::Set {
        let (four, six): (Vec<Ranges>, Vec<Ranges>) = sets.into_iter().unzip();
        (merged(four.concat()), merged(six.concat()))
    }

    fn minus(one: &Self::Set, other: &Self::Set) -> Self::Set {
        (
            without(&one.0, &other.0, IPV4_TOP),
            without(&one.1, &other.1, u128::MAX),
        )
    }

    fn is_empty(set: &Self::Set) -> bool {
        set.0.is_empty() && set.1.is_empty()
    }

    fn variable<'a>(table: &'a Variables, name: &str) -> Option<&'a str> {
        table.addresses.get(name).map(String::as_str)
    }
}

impl Addresses {
    /// The addresses `text` names, its variables resolved by `table`.
    pub(crate) fn read(text: &str, table: &Variables) -> Result<Self, Unread> {
        let set = evaluate::<AddressDomain>(text, table, 0)?;
        if AddressDomain::is_empty(&set) {
            return Err(Unread::Malformed(format!("{text} names no address")));
        }
        if set == AddressDomain::every() {
            return Ok(Self::Any);
        }
        let mut prefixes = cover(Family::Ipv4, set.0);
        prefixes.extend(cover(Family::Ipv6, set.1));
        Ok(Self::Prefixes(prefixes))
    }

    /// Whether the set holds `address`.
    #[must_use]
    pub fn holds(&self, address: IpAddr) -> bool {
        match self {
            Self::Any => true,
            Self::Prefixes(prefixes) => prefixes.iter().any(|prefix| prefix.contains(address)),
        }
    }
}

impl fmt::Display for Addresses {
    /// `any`, or the prefixes as a group.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => formatter.write_str("any"),
            Self::Prefixes(prefixes) => {
                formatter.write_str("[")?;
                for (index, prefix) in prefixes.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(",")?;
                    }
                    write!(formatter, "{prefix}")?;
                }
                formatter.write_str("]")
            }
        }
    }
}

/// The ports a rule's header names: every port, or a set of ranges, the
/// fewest that hold it, in order.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Ports {
    /// `any`: every port.
    Any,
    /// The ranges, each its first and last port, apart and in order.
    Ranges(Vec<(u16, u16)>),
}

/// The ports' domain: one range list.
struct PortDomain;

/// A port's number.
fn port(text: &str) -> Result<u128, Unread> {
    let text = text.trim();
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Unread::Malformed(format!(
            "{text:?} is no port, range, group or variable"
        )));
    }
    text.parse::<u16>()
        .map(u128::from)
        .map_err(|_| Unread::Malformed(format!("{text} is past the last port, 65535")))
}

impl Domain for PortDomain {
    type Set = Ranges;

    fn every() -> Self::Set {
        vec![(0, u128::from(u16::MAX))]
    }

    fn value(text: &str) -> Result<Self::Set, Unread> {
        let Some((first, last)) = text.split_once(':') else {
            let value = port(text)?;
            return Ok(vec![(value, value)]);
        };
        let first = if first.trim().is_empty() {
            0
        } else {
            port(first)?
        };
        let last = if last.trim().is_empty() {
            u128::from(u16::MAX)
        } else {
            port(last)?
        };
        if first > last {
            return Err(Unread::Malformed(format!(
                "{text}: a range's first port is at most its last"
            )));
        }
        Ok(vec![(first, last)])
    }

    fn union(sets: Vec<Self::Set>) -> Self::Set {
        merged(sets.concat())
    }

    fn minus(one: &Self::Set, other: &Self::Set) -> Self::Set {
        without(one, other, u128::from(u16::MAX))
    }

    fn is_empty(set: &Self::Set) -> bool {
        set.is_empty()
    }

    fn variable<'a>(table: &'a Variables, name: &str) -> Option<&'a str> {
        table.ports.get(name).map(String::as_str)
    }
}

impl Ports {
    /// The ports `text` names, its variables resolved by `table`.
    pub(crate) fn read(text: &str, table: &Variables) -> Result<Self, Unread> {
        let set = evaluate::<PortDomain>(text, table, 0)?;
        if PortDomain::is_empty(&set) {
            return Err(Unread::Malformed(format!("{text} names no port")));
        }
        if set == PortDomain::every() {
            return Ok(Self::Any);
        }
        Ok(Self::Ranges(
            set.into_iter()
                .filter_map(|(first, last)| {
                    Some((u16::try_from(first).ok()?, u16::try_from(last).ok()?))
                })
                .collect(),
        ))
    }

    /// Whether the set holds `port`.
    #[must_use]
    pub fn holds(&self, port: u16) -> bool {
        match self {
            Self::Any => true,
            Self::Ranges(ranges) => ranges
                .iter()
                .any(|&(first, last)| first <= port && port <= last),
        }
    }
}

impl fmt::Display for Ports {
    /// `any`, or the ranges as a group, a single port as its number.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => formatter.write_str("any"),
            Self::Ranges(ranges) => {
                formatter.write_str("[")?;
                for (index, (first, last)) in ranges.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(",")?;
                    }
                    if first == last {
                        write!(formatter, "{first}")?;
                    } else {
                        write!(formatter, "{first}:{last}")?;
                    }
                }
                formatter.write_str("]")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::{
        Addresses, Direction, Domain, PROTOCOLS, PortDomain, Ports, Protocol, Ranges, Unread,
        Variables, evaluate,
    };

    /// ET Open's variables, as a router with one home network has them.
    fn table() -> Variables {
        Variables::new()
            .address("HOME_NET", "[192.168.0.0/16,fd00::/8]")
            .address("EXTERNAL_NET", "!$HOME_NET")
            .address("HTTP_SERVERS", "$HOME_NET")
            .address("LOOP", "[$LOOP]")
            .port("HTTP_PORTS", "[80,8080:8081]")
    }

    fn addresses(text: &str) -> String {
        Addresses::read(text, &table()).expect(text).to_string()
    }

    fn ports(text: &str) -> String {
        Ports::read(text, &table()).expect(text).to_string()
    }

    /// Verifies: REQ-IDS-2. Technique: syntax. Oracle: specification.
    /// Every form of an address expression the documentation gives reads
    /// into the one set it names: `any`, an address, a prefix, a
    /// negation, a group nested at will, a variable naming a variable
    /// (Suricata 8, "Rules Format", "Source and destination").
    #[test]
    fn every_form_of_an_address_reads_into_the_set_it_names() {
        assert_eq!(addresses("any"), "any");
        assert_eq!(addresses("[0.0.0.0/0,::/0]"), "any");
        assert_eq!(addresses("1.1.1.1"), "[1.1.1.1/32]");
        assert_eq!(addresses("10.0.0.7/24"), "[10.0.0.0/24]");
        assert_eq!(
            addresses("[10.0.0.0/24, !10.0.0.5]"),
            "[10.0.0.0/30,10.0.0.4/32,10.0.0.6/31,10.0.0.8/29,10.0.0.16/28,10.0.0.32/27,10.0.0.64/26,10.0.0.128/25]"
        );
        assert_eq!(addresses("[10.0.0.0/25,10.0.0.128/25]"), "[10.0.0.0/24]");
        assert_eq!(addresses("$HOME_NET"), "[192.168.0.0/16,fd00::/8]");
        assert_eq!(
            addresses("[$HOME_NET,$HTTP_SERVERS]"),
            "[192.168.0.0/16,fd00::/8]"
        );
        assert_eq!(
            addresses("[1.0.0.0/8,[2.0.0.0/8,![2.1.0.0/16]]]"),
            "[1.0.0.0/8,2.0.0.0/16,2.2.0.0/15,2.4.0.0/14,2.8.0.0/13,2.16.0.0/12,2.32.0.0/11,2.64.0.0/10,2.128.0.0/9]"
        );
        let external = Addresses::read("$EXTERNAL_NET", &table()).expect("the outside");
        assert!(external.holds("8.8.8.8".parse().expect("an address")));
        assert!(!external.holds("192.168.1.1".parse().expect("an address")));
        assert!(external.holds("2001:db8::1".parse().expect("an address")));
        assert!(!external.holds("fd12::1".parse().expect("an address")));
        assert!(Addresses::Any.holds("::1".parse().expect("an address")));
        assert_eq!(
            Addresses::read("[$EXTERNAL_NET,!255.255.255.255]", &table())
                .map(|set| set.holds("255.255.255.255".parse().expect("an address"))),
            Ok(false)
        );
        let outside =
            Addresses::read("![1.1.1.1, 1.1.1.2]", &table()).expect("every other address");
        for (address, held) in [
            ("1.1.1.0", true),
            ("1.1.1.1", false),
            ("1.1.1.2", false),
            ("1.1.1.3", true),
            ("::", true),
        ] {
            assert_eq!(
                outside.holds(address.parse().expect("an address")),
                held,
                "{address}"
            );
        }
    }

    /// Verifies: REQ-IDS-2. Technique: partition. Oracle: specification.
    /// An address expression that names no set is refused: not an
    /// address, a negation of everything, an empty group, an unclosed
    /// one, a variable not in the table or naming itself.
    #[test]
    fn an_address_that_names_no_set_is_refused() {
        for text in [
            "1.1.1",
            "1.1.1.1/33",
            "!any",
            "[1.1.1.1,!1.1.1.1]",
            "[]",
            "[1.1.1.1,]",
            "[1.1.1.1",
            "host",
            "1.1.1.1/x",
        ] {
            assert!(
                matches!(Addresses::read(text, &table()), Err(Unread::Malformed(_))),
                "{text}"
            );
        }
        assert_eq!(
            Addresses::read("$SQL_SERVERS", &table()),
            Err(Unread::Unresolved("SQL_SERVERS".to_owned()))
        );
        assert!(matches!(
            Addresses::read("$LOOP", &table()),
            Err(Unread::Malformed(_))
        ));
    }

    /// Verifies: REQ-IDS-2. Technique: syntax. Oracle: specification.
    /// Every form of a port expression the documentation gives reads
    /// into the one set it names: `any`, a port, a range open at either
    /// end, a negation, a group with exceptions, a variable (Suricata 8,
    /// "Rules Format", "Ports").
    #[test]
    fn every_form_of_a_port_reads_into_the_set_it_names() {
        assert_eq!(ports("any"), "any");
        assert_eq!(ports("0:"), "any");
        assert_eq!(ports("80"), "[80]");
        assert_eq!(ports("[80, 81, 82]"), "[80:82]");
        assert_eq!(ports("[80: 82]"), "[80:82]");
        assert_eq!(ports("[1024: ]"), "[1024:65535]");
        assert_eq!(ports(":1023"), "[0:1023]");
        assert_eq!(ports("!80"), "[0:79,81:65535]");
        assert_eq!(ports("[80:100,!99]"), "[80:98,100]");
        assert_eq!(ports("[1:80,![2,4]]"), "[1,3,5:80]");
        assert_eq!(ports("$HTTP_PORTS"), "[80,8080:8081]");
        assert_eq!(ports("!$HTTP_PORTS"), "[0:79,81:8079,8082:65535]");
        assert_eq!(ports("[1024:5000,49152:]"), "[1024:5000,49152:65535]");
        let set = Ports::read("[1024:5000]", &table()).expect("ports");
        assert!(set.holds(1024) && set.holds(5000) && !set.holds(5001));
        assert!(Ports::Any.holds(0));
    }

    /// Verifies: REQ-IDS-2. Technique: boundary. Oracle: specification.
    /// A port expression that names no set is refused: past 65535, a
    /// reversed range, no number, the negation of every port, a variable
    /// not in the table.
    #[test]
    fn a_port_that_names_no_set_is_refused() {
        for text in [
            "65536", "90:80", "http", "!any", "[80,!80]", "-1", "[]", "8 0",
        ] {
            assert!(
                matches!(Ports::read(text, &table()), Err(Unread::Malformed(_))),
                "{text}"
            );
        }
        assert_eq!(ports("65535"), "[65535]");
        assert_eq!(
            Ports::read("$ORACLE_PORTS", &table()),
            Err(Unread::Unresolved("ORACLE_PORTS".to_owned()))
        );
    }

    thread_local! {
        /// The number of sets each union of the counted domain took.
        static UNIONS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    }

    /// Ports, each union's count of sets kept in [`UNIONS`].
    struct Counted;

    impl Domain for Counted {
        type Set = Ranges;

        fn every() -> Self::Set {
            PortDomain::every()
        }

        fn value(text: &str) -> Result<Self::Set, Unread> {
            PortDomain::value(text)
        }

        fn union(sets: Vec<Self::Set>) -> Self::Set {
            UNIONS.with(|unions| unions.borrow_mut().push(sets.len()));
            PortDomain::union(sets)
        }

        fn minus(one: &Self::Set, other: &Self::Set) -> Self::Set {
            PortDomain::minus(one, other)
        }

        fn is_empty(set: &Self::Set) -> bool {
            PortDomain::is_empty(set)
        }

        fn variable<'a>(table: &'a Variables, name: &str) -> Option<&'a str> {
            PortDomain::variable(table, name)
        }
    }

    /// Verifies: REQ-IDS-10. Technique: scenario. Oracle: specification.
    /// A group's items are merged once, its kept ones in one union and its
    /// negated ones in another, not one union per item: a group of n items
    /// costs one sort of n ranges, where a union per item sorted the set
    /// so far again for each, n squared.
    #[test]
    fn a_group_is_merged_once() {
        let items: Vec<String> = (0..1_000).map(|item| (item * 2).to_string()).collect();
        let group = format!("[{},!0]", items.join(","));
        let set = evaluate::<Counted>(&group, &table(), 0).expect("a group of ports");
        assert_eq!(UNIONS.with(RefCell::take), [1_000, 1]);
        assert_eq!(set.len(), 999);
        assert_eq!(set.first(), Some(&(2, 2)));
        let negated = evaluate::<Counted>("[!0,!$HTTP_PORTS]", &table(), 0).expect("ports");
        assert_eq!(UNIONS.with(RefCell::take), [2, 0, 2]);
        assert!(!Counted::is_empty(&negated) && !negated.contains(&(0, 0)));
    }

    /// Verifies: REQ-IDS-2. Technique: partition. Oracle: specification.
    /// The carried protocols and directions read by their words, and no
    /// other (Suricata 8, "Rules Format": `=>` and `<-` are outside the
    /// carried set or the language).
    #[test]
    fn protocols_and_directions_read_by_their_words() {
        for protocol in PROTOCOLS {
            assert_eq!(Protocol::named(&protocol.to_string()), Some(protocol));
        }
        assert_eq!(Protocol::named("quic"), None);
        assert_eq!(Direction::named("->"), Some(Direction::Forward));
        assert_eq!(Direction::named("<>"), Some(Direction::Either));
        assert_eq!(Direction::named("<-"), None);
        assert_eq!(Direction::named("=>"), None);
        assert_eq!(Direction::Forward.to_string(), "->");
        assert_eq!(Direction::Either.to_string(), "<>");
    }
}
