// SPDX-License-Identifier: Apache-2.0

//! The networks file (Q-144; docs/boot/testd.md, "The networks beside it"):
//! the networks a configuration declares, one line each -- its name,
//! `provider` or `consumer`, its address as written (`dhcp`, `pppoe` or an
//! address with its prefix), its VLAN id, what the internet is to it
//! (Q-330), the range it hands out, the socket it is bound to, whether it
//! arrives there tagged, its own range where somebody else hands it an
//! address out of one, and its place among several ways out (Q-272) --
//! every column written, `-` where a network has none of it, each in the
//! one escape of a table's column, as a field of the world is
//! (`atomos_tsv::escape`).
//!
//! Three sides hold it: the build writes it into a test image, `atomos
//! test` reads it back for the wires it gives a machine and writes the rows
//! it hands the prober, and the prober reads it to stand on each network.
//! Its columns are declared here once, and each is read here once into the
//! value it holds ([`Network`]) and written from it, by the workspace's one
//! reader of tab-separated values: no side reads a column of its own, and
//! none holds a form of its own.

use std::borrow::Cow;
use std::fmt;
use std::net::Ipv4Addr;
use std::num::NonZeroU8;
use std::ops::RangeInclusive;

use atomos_tsv::{Escaped, Form, Refused, Unwritable};

/// Where a test image carries it.
pub const FILE: &str = "/usr/lib/atomos/networks";

/// The name of the column of a network's name.
const NAME: &str = "name";
/// The name of the column of its role.
const ROLE: &str = "role";
/// The name of the column of its address.
const ADDRESS: &str = "address";
/// The name of the column of its VLAN id.
const VLAN: &str = "vlan";
/// The name of the column of what the internet is to it.
const INTERNET: &str = "internet";
/// The name of the column of the range it hands out.
const RANGE: &str = "range";
/// The name of the column of the socket it is bound to.
const SOCKET: &str = "socket";
/// The name of the column of whether it arrives there tagged.
const TAGGING: &str = "tagging";
/// The name of the column of its own range.
const OWN_RANGE: &str = "own range";
/// The name of the column of its place among several ways out.
const PRIORITY: &str = "priority";

/// The file's columns, in their order.
const COLUMNS: [&str; 10] = [
    NAME, ROLE, ADDRESS, VLAN, INTERNET, RANGE, SOCKET, TAGGING, OWN_RANGE, PRIORITY,
];

/// The one form the file is read and written by: every column in the one
/// escape, which the form writes and reads back, refusing an unknown escape
/// at its line and column.
const NETWORKS: Escaped<10> = Form::new(COLUMNS).with_escaped(&COLUMNS);

/// The word of a column that says a network has none of it.
const NONE: &str = "-";

/// The word of a network that arrives on its socket tagged.
const TAGGED: &str = "tagged";

/// The word of one that arrives there untagged.
const UNTAGGED: &str = "untagged";

/// A network, a row of the networks file: every column read into the value
/// it holds, unescaped, and none where the column says `-`.
///
/// A line has no bound on its length: a name and a socket are as long as
/// the configuration writes them, and no side reads a line into a buffer
/// of a size of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    /// Its name.
    pub name: String,
    /// What the machine is on it.
    pub role: Role,
    /// How the machine comes by its address on it.
    pub address: Address,
    /// The VLAN id it is carried under, where it has one.
    pub vlan: Option<Vlan>,
    /// What the internet is to it (Q-330).
    pub internet: Internet,
    /// The range it hands out, where the machine runs it.
    pub range: Option<Pool>,
    /// The socket it is bound to, and whether it arrives there tagged,
    /// where the image is bound to one.
    pub socket: Option<Socket>,
    /// Its own range, where somebody else hands the machine an address out
    /// of one.
    pub own_range: Option<Subnet>,
    /// Its place among several ways out (Q-272), the first `1`.
    pub priority: Option<NonZeroU8>,
}

/// What the machine is on a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// It runs the network: it addresses it, serves DHCP and answers DNS.
    Provider,
    /// Somebody else runs it, and the machine is on it.
    Consumer,
}

/// How the machine comes by its address on a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Address {
    /// The network's DHCP server hands it one: `dhcp`.
    Dhcp,
    /// The session the machine dials hands it one: `pppoe`.
    Pppoe,
    /// It is written: the machine's address with the network's prefix
    /// length.
    Fixed(Prefixed),
}

/// An IPv4 address with a prefix length of thirty-two at the most:
/// `192.168.10.1/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefixed {
    /// The address.
    address: Ipv4Addr,
    /// The prefix length.
    prefix: u8,
}

/// A VLAN id a network is carried under: 1 to 4094, 802.1Q's, which
/// reserves 0 and 4095.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vlan(u16);

/// What the internet is to a network (Q-330).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Internet {
    /// It is not behind it: `-`.
    None,
    /// It is behind it and does not reach in: `outbound`.
    Outbound,
    /// It reaches in: `exposed`.
    Exposed,
}

/// The addresses a network hands out, the first and the last, the first
/// not above the last: `192.168.10.100-192.168.10.200`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pool {
    /// The first address handed out.
    first: Ipv4Addr,
    /// The last.
    last: Ipv4Addr,
}

/// The socket a network is bound to, as the settings or the configuration
/// name it -- a hardware address, a PCI slot or a bond -- and whether the
/// network arrives there tagged with its VLAN id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socket {
    /// Its name.
    name: String,
    /// Whether the network arrives there tagged.
    tagged: bool,
}

/// A network's range: its first address and prefix length, no host bit
/// set, from a /1 to a /30 -- so that it has a host beside the machine's
/// address: `192.168.1.0/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subnet {
    /// Its first address.
    first: Ipv4Addr,
    /// Its prefix length.
    prefix: u8,
}

/// A column of the file that holds a value of its own kind, which a line
/// can say wrong: every one but the name and the socket, which hold any
/// text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Column {
    /// The role.
    Role,
    /// The address.
    Address,
    /// The VLAN id.
    Vlan,
    /// What the internet is to the network.
    Internet,
    /// The range it hands out.
    Range,
    /// Whether it arrives on its socket tagged.
    Tagging,
    /// Its own range.
    OwnRange,
    /// Its place among several ways out.
    Priority,
}

/// A networks file that is not one: the line, counting from one, and what
/// is wrong with it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A line that is no row of ten columns: one missing, empty or one too
    /// many, or one holding a carriage return.
    #[error(transparent)]
    Form(#[from] Refused),
    /// A column that says no value of its kind.
    #[error(
        "line {line} has {said:?} in the column `{}`, which holds {}",
        .column.word(),
        .column.holds()
    )]
    Column {
        /// The line, counting from one.
        line: usize,
        /// The column.
        column: Column,
        /// What it says, unescaped.
        said: String,
    },
}

impl Network {
    /// Its row, without the line's end: what [`Network::read`] reads back as
    /// the same network.
    ///
    /// # Errors
    ///
    /// [`Unwritable`]: a name empty or white space alone, or beginning with
    /// `#`, which would make the line a table's prose.
    pub fn row(&self) -> Result<String, Unwritable> {
        let socket = self.socket.as_ref();
        NETWORKS.write([
            &self.name,
            self.role.word(),
            &self.address.to_string(),
            &said(self.vlan),
            self.internet.word(),
            &said(self.range),
            socket.map_or(NONE, |socket| socket.name.as_str()),
            socket.map_or(NONE, Socket::tagging),
            &said(self.own_range),
            &said(self.priority),
        ])
    }

    /// Every network of the networks file `text`, in its order; a blank
    /// line, or one beginning with `#`, is none.
    ///
    /// # Errors
    ///
    /// [`Error`], for the first line that is no row of ten columns, or one
    /// of whose columns says no value of its kind, by its number.
    pub fn read(text: &str) -> Result<Vec<Self>, Error> {
        NETWORKS
            .rows(text)
            .map(|row| {
                let row = row?;
                let line = row.line;
                let [
                    name,
                    role,
                    address,
                    vlan,
                    internet,
                    range,
                    socket,
                    tagging,
                    own_range,
                    priority,
                ] = row.values.map(Cow::into_owned);
                let at = |column| (line, column);
                // Each column refused in the file's order: the first wrong
                // is the one said.
                Ok(Self {
                    role: value(&role, Role::read, at(Column::Role))?,
                    address: value(&address, Address::read, at(Column::Address))?,
                    vlan: optional(&vlan, Vlan::read, at(Column::Vlan))?,
                    internet: value(&internet, Internet::read, at(Column::Internet))?,
                    range: optional(&range, Pool::read, at(Column::Range))?,
                    socket: match (socket == NONE, tagging.as_str()) {
                        (true, NONE) => None,
                        (false, TAGGED | UNTAGGED) => Some(Socket {
                            tagged: tagging == TAGGED,
                            name: socket,
                        }),
                        _ => return Err(refusal(&tagging, at(Column::Tagging))),
                    },
                    own_range: optional(&own_range, Subnet::read, at(Column::OwnRange))?,
                    priority: optional(&priority, decimal::<NonZeroU8>, at(Column::Priority))?,
                    name,
                })
            })
            .collect()
    }
}

impl Role {
    /// Every role, in no order of meaning.
    const ALL: [Self; 2] = [Self::Provider, Self::Consumer];

    /// Its word, as its column holds it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Provider => "provider",
            Self::Consumer => "consumer",
        }
    }

    /// The role whose word is `word`.
    fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|role| role.word() == word)
    }
}

impl Address {
    /// The address its column holds: `dhcp`, `pppoe` or a [`Prefixed`].
    fn read(text: &str) -> Option<Self> {
        match text {
            "dhcp" => Some(Self::Dhcp),
            "pppoe" => Some(Self::Pppoe),
            _ => Prefixed::read(text).map(Self::Fixed),
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dhcp => formatter.write_str("dhcp"),
            Self::Pppoe => formatter.write_str("pppoe"),
            Self::Fixed(prefixed) => fmt::Display::fmt(prefixed, formatter),
        }
    }
}

impl Prefixed {
    /// `address` with the prefix length `prefix`; none for a prefix length
    /// longer than the address's thirty-two bits.
    #[must_use]
    pub fn new(address: Ipv4Addr, prefix: u8) -> Option<Self> {
        (prefix <= 32).then_some(Self { address, prefix })
    }

    /// The address.
    #[must_use]
    pub fn address(self) -> Ipv4Addr {
        self.address
    }

    /// The prefix length.
    #[must_use]
    pub fn prefix(self) -> u8 {
        self.prefix
    }

    /// The address and prefix length `text` says, as [`fmt::Display`]
    /// writes them.
    fn read(text: &str) -> Option<Self> {
        let (address, prefix) = text.split_once('/')?;
        Self::new(address.parse().ok()?, decimal(prefix)?)
    }
}

impl fmt::Display for Prefixed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.address, self.prefix)
    }
}

impl Vlan {
    /// The ids a network is carried under.
    const IDS: RangeInclusive<u16> = 1..=4094;

    /// The VLAN id `id`; none for 0 and for one above 4094.
    #[must_use]
    pub fn new(id: u16) -> Option<Self> {
        Self::IDS.contains(&id).then_some(Self(id))
    }

    /// The id.
    #[must_use]
    pub fn id(self) -> u16 {
        self.0
    }

    /// The id `text` says, a decimal.
    fn read(text: &str) -> Option<Self> {
        Self::new(decimal(text)?)
    }
}

impl fmt::Display for Vlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

impl Internet {
    /// Every answer, in no order of meaning.
    const ALL: [Self; 3] = [Self::None, Self::Outbound, Self::Exposed];

    /// Its word, as its column holds it: `-` for [`Internet::None`].
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::None => NONE,
            Self::Outbound => "outbound",
            Self::Exposed => "exposed",
        }
    }

    /// The answer whose word is `word`.
    fn read(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|internet| internet.word() == word)
    }
}

impl Pool {
    /// The addresses from `first` to `last`; none where `first` is above
    /// `last`.
    #[must_use]
    pub fn new(first: Ipv4Addr, last: Ipv4Addr) -> Option<Self> {
        (first <= last).then_some(Self { first, last })
    }

    /// The first address handed out.
    #[must_use]
    pub fn first(self) -> Ipv4Addr {
        self.first
    }

    /// The last.
    #[must_use]
    pub fn last(self) -> Ipv4Addr {
        self.last
    }

    /// The addresses `text` says, as [`fmt::Display`] writes them.
    fn read(text: &str) -> Option<Self> {
        let (first, last) = text.split_once('-')?;
        Self::new(first.parse().ok()?, last.parse().ok()?)
    }
}

impl fmt::Display for Pool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}-{}", self.first, self.last)
    }
}

impl Socket {
    /// The socket `name`, the network arriving there `tagged` or not; none
    /// for a name its column cannot hold: `-`, which says no socket, or one
    /// written as nothing or as white space alone.
    #[must_use]
    pub fn new(name: String, tagged: bool) -> Option<Self> {
        let written = atomos_tsv::escape(&name);
        (written != NONE && !written.trim().is_empty()).then_some(Self { name, tagged })
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether the network arrives there tagged with its VLAN id.
    #[must_use]
    pub fn tagged(&self) -> bool {
        self.tagged
    }

    /// The word of the tagging column beside it.
    fn tagging(&self) -> &'static str {
        if self.tagged { TAGGED } else { UNTAGGED }
    }
}

impl Subnet {
    /// The prefix lengths a network's range has.
    const PREFIXES: RangeInclusive<u8> = 1..=30;

    /// The network of `first` and `prefix`; none for a prefix length out of
    /// 1 to 30, or a `first` with a host bit set.
    #[must_use]
    pub fn new(first: Ipv4Addr, prefix: u8) -> Option<Self> {
        (Self::PREFIXES.contains(&prefix) && (u32::from(first) & (u32::MAX >> prefix)) == 0)
            .then_some(Self { first, prefix })
    }

    /// Its first address.
    #[must_use]
    pub fn first(self) -> Ipv4Addr {
        self.first
    }

    /// Its prefix length.
    #[must_use]
    pub fn prefix(self) -> u8 {
        self.prefix
    }

    /// The network `text` says, as [`fmt::Display`] writes it.
    fn read(text: &str) -> Option<Self> {
        let (first, prefix) = text.split_once('/')?;
        Self::new(first.parse().ok()?, decimal(prefix)?)
    }
}

impl fmt::Display for Subnet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.first, self.prefix)
    }
}

impl Column {
    /// Its word, the name the file's form gives it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Role => ROLE,
            Self::Address => ADDRESS,
            Self::Vlan => VLAN,
            Self::Internet => INTERNET,
            Self::Range => RANGE,
            Self::Tagging => TAGGING,
            Self::OwnRange => OWN_RANGE,
            Self::Priority => PRIORITY,
        }
    }

    /// What it holds, as a refusal says it.
    #[must_use]
    pub fn holds(self) -> &'static str {
        match self {
            Self::Role => "`provider` or `consumer`",
            Self::Address => {
                "`dhcp`, `pppoe`, or an IPv4 address with a prefix length of 32 at the most: \
                 192.168.10.1/24"
            }
            Self::Vlan => "a VLAN id, 1 to 4094, or `-`",
            Self::Internet => "`exposed`, `outbound` or `-`",
            Self::Range => {
                "the first and the last address handed out, the first not above the last: \
                 192.168.10.100-192.168.10.200, or `-`"
            }
            Self::Tagging => "`tagged` or `untagged` beside a socket, and `-` beside none",
            Self::OwnRange => {
                "a network's first address and prefix length, 1 to 30, no host bit set: \
                 192.168.1.0/24, or `-`"
            }
            Self::Priority => "a place among ways out, 1 to 255, or `-`",
        }
    }
}

/// The value `said` says, read by `read`, in the column `at` -- its line
/// and the column; or the refusal of what it says.
fn value<T>(
    said: &str,
    read: impl FnOnce(&str) -> Option<T>,
    at: (usize, Column),
) -> Result<T, Error> {
    read(said).ok_or_else(|| refusal(said, at))
}

/// The value `said` says, as [`value`] reads it, or none where it says
/// `-`.
fn optional<T>(
    said: &str,
    read: impl FnOnce(&str) -> Option<T>,
    at: (usize, Column),
) -> Result<Option<T>, Error> {
    if said == NONE {
        Ok(None)
    } else {
        value(said, read, at).map(Some)
    }
}

/// The refusal of `said` in the column `at`, its line and the column.
fn refusal(said: &str, (line, column): (usize, Column)) -> Error {
    Error::Column {
        line,
        column,
        said: said.to_owned(),
    }
}

/// `value` as its column holds it, `-` for none.
fn said(value: Option<impl fmt::Display>) -> String {
    value.map_or_else(|| NONE.to_owned(), |value| value.to_string())
}

/// The number `text` says as a decimal is written: digits alone, and no
/// zero before another digit.
fn decimal<T: std::str::FromStr>(text: &str) -> Option<T> {
    if text.starts_with('+') || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }
    text.parse().ok()
}

/// The networks file of `networks`, a row each in their order, each ended
/// by a newline: what [`Network::read`] reads back as the same networks.
///
/// # Errors
///
/// [`Unwritable`] for the first network whose row cannot be written
/// ([`Network::row`]).
pub fn written(networks: &[Network]) -> Result<String, Unwritable> {
    let mut out = String::new();
    for network in networks {
        out.push_str(&network.row()?);
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::num::NonZeroU8;

    use atomos_tsv::{Misfit, Unwritable};
    use proptest::prelude::*;

    use super::{
        Address, Column, Error, Internet, Network, Pool, Prefixed, Role, Socket, Subnet, Vlan,
        written,
    };

    /// The router of docs/boot/testd.md's example, its first network bound.
    const ROUTER: &str = "uplink\tconsumer\tdhcp\t-\texposed\t-\tpci-0000:00:10.0\tuntagged\t-\t-\n\
                          private\tprovider\t192.168.10.1/24\t10\t-\t192.168.10.100-192.168.10.200\t-\t-\t-\t-\n";

    /// The network `a`, a consumer's joined by DHCP with nothing else said,
    /// its column `at` -- counting from nought -- saying `said` instead: a
    /// line of the file.
    fn saying(at: usize, said: &str) -> String {
        let mut columns = ["a", "consumer", "dhcp", "-", "-", "-", "-", "-", "-", "-"];
        columns[at] = said;
        columns.join("\t") + "\n"
    }

    /// The network `name`, a consumer's joined by DHCP with nothing else
    /// said: what [`saying`] reads as where it changes nothing.
    fn joined_by_dhcp(name: &str) -> Network {
        Network {
            name: name.to_owned(),
            role: Role::Consumer,
            address: Address::Dhcp,
            vlan: None,
            internet: Internet::None,
            range: None,
            socket: None,
            own_range: None,
            priority: None,
        }
    }

    /// The one network the line `text` reads as.
    fn the_one(text: &str) -> Network {
        let mut read = Network::read(text).expect("a network");
        assert_eq!(read.len(), 1, "{text:?}");
        read.remove(0)
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition. Oracle: specification
    /// -- docs/boot/testd.md's example, each column's value where the
    /// document puts it, and each column unescaped as a field of the world
    /// is.
    #[test]
    fn every_network_is_read_into_the_values_its_columns_say() {
        let read = Network::read(ROUTER).expect("read");
        assert_eq!(
            read,
            [
                Network {
                    internet: Internet::Exposed,
                    socket: Socket::new("pci-0000:00:10.0".to_owned(), false),
                    ..joined_by_dhcp("uplink")
                },
                Network {
                    role: Role::Provider,
                    address: Address::Fixed(
                        Prefixed::new(Ipv4Addr::new(192, 168, 10, 1), 24).expect("an address")
                    ),
                    vlan: Vlan::new(10),
                    range: Pool::new(
                        Ipv4Addr::new(192, 168, 10, 100),
                        Ipv4Addr::new(192, 168, 10, 200)
                    ),
                    ..joined_by_dhcp("private")
                },
            ]
        );
        // A blank line and a comment are no network.
        let commented = format!("\n# the router\n{ROUTER}");
        assert_eq!(Network::read(&commented), Ok(read));
        // A name and a socket escaped as the world's fields are.
        assert_eq!(
            the_one("a\\tb\tconsumer\tdhcp\t-\t-\t-\tcard\\\\0\ttagged\t-\t-\n"),
            Network {
                socket: Socket::new("card\\0".to_owned(), true),
                ..joined_by_dhcp("a\tb")
            }
        );
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition over each column's
    /// kinds of value, and boundary -- a VLAN id of 1 and of 4094, a prefix
    /// length of 0 and of 32, an own range of /1 and of /30, a place of 1
    /// and of 255, a range of one address. Oracle: specification -- the
    /// columns docs/boot/testd.md names, the values 802.1Q and the
    /// configuration's rules admit.
    #[test]
    fn each_column_is_read_as_each_value_it_holds() {
        let address = |octets: [u8; 4], prefix| {
            Address::Fixed(Prefixed::new(Ipv4Addr::from(octets), prefix).expect("an address"))
        };
        assert_eq!(the_one(&saying(1, "provider")).role, Role::Provider);
        assert_eq!(the_one(&saying(1, "consumer")).role, Role::Consumer);
        assert_eq!(the_one(&saying(2, "pppoe")).address, Address::Pppoe);
        assert_eq!(the_one(&saying(2, "dhcp")).address, Address::Dhcp);
        assert_eq!(the_one(&saying(2, "0.0.0.0/0")).address, address([0; 4], 0));
        assert_eq!(
            the_one(&saying(2, "10.0.0.1/32")).address,
            address([10, 0, 0, 1], 32)
        );
        assert_eq!(the_one(&saying(3, "1")).vlan, Vlan::new(1));
        assert_eq!(the_one(&saying(3, "4094")).vlan.map(Vlan::id), Some(4094));
        assert_eq!(the_one(&saying(4, "outbound")).internet, Internet::Outbound);
        assert_eq!(the_one(&saying(4, "exposed")).internet, Internet::Exposed);
        let alone = Ipv4Addr::new(10, 0, 0, 5);
        assert_eq!(
            the_one(&saying(5, "10.0.0.5-10.0.0.5")).range,
            Pool::new(alone, alone)
        );
        let bound = "a\tconsumer\tdhcp\t-\t-\t-\ttrunk\t";
        assert_eq!(
            the_one(&format!("{bound}tagged\t-\t-\n")).socket,
            Socket::new("trunk".to_owned(), true)
        );
        assert_eq!(
            the_one(&format!("{bound}untagged\t-\t-\n")).socket,
            Socket::new("trunk".to_owned(), false)
        );
        assert_eq!(
            the_one(&saying(8, "128.0.0.0/1")).own_range,
            Subnet::new(Ipv4Addr::new(128, 0, 0, 0), 1)
        );
        assert_eq!(
            the_one(&saying(8, "10.0.0.8/30")).own_range,
            Subnet::new(Ipv4Addr::new(10, 0, 0, 8), 30)
        );
        assert_eq!(the_one(&saying(9, "1")).priority, NonZeroU8::new(1));
        assert_eq!(the_one(&saying(9, "255")).priority, NonZeroU8::new(255));
        assert_eq!(the_one(&saying(0, "a")), joined_by_dhcp("a"));
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition over each column's
    /// wrong values, and boundary -- a VLAN id of 0 and of 4095, a prefix
    /// length of 33, an own range of /0 and of /31, a place of 0 and of
    /// 256. Oracle: specification -- what docs/boot/testd.md's columns and
    /// 802.1Q admit, a decimal as it is written, refused at its line by its
    /// column, never read as another value.
    #[test]
    fn a_column_that_says_no_value_of_its_kind_is_refused_at_its_line() {
        let wrong = [
            (1, "router", Column::Role),
            (1, "Provider", Column::Role),
            (2, "-", Column::Address),
            (2, "10.0.0.1", Column::Address),
            (2, "10.0.0.1/33", Column::Address),
            (2, "010.0.0.1/24", Column::Address),
            (2, "10.0.0.1/024", Column::Address),
            (2, "10.0.0.1/+24", Column::Address),
            (3, "0", Column::Vlan),
            (3, "4095", Column::Vlan),
            (3, "65536", Column::Vlan),
            (3, "ten", Column::Vlan),
            (3, "010", Column::Vlan),
            (3, "+10", Column::Vlan),
            (4, "none", Column::Internet),
            (4, "public", Column::Internet),
            (5, "10.0.0.5", Column::Range),
            (5, "10.0.0.9-10.0.0.5", Column::Range),
            (5, "10.0.0.5-", Column::Range),
            (7, "tagged", Column::Tagging),
            (8, "192.168.1.0", Column::OwnRange),
            (8, "0.0.0.0/0", Column::OwnRange),
            (8, "192.168.1.0/31", Column::OwnRange),
            (8, "192.168.1.1/24", Column::OwnRange),
            (9, "0", Column::Priority),
            (9, "256", Column::Priority),
            (9, "01", Column::Priority),
            (9, "first", Column::Priority),
        ];
        for (at, said, column) in wrong {
            let text = format!("{}{}", saying(0, "b"), saying(at, said));
            let refused = Network::read(&text).expect_err(said);
            assert_eq!(
                refused,
                Error::Column {
                    line: 2,
                    column,
                    said: said.to_owned()
                },
                "{said:?}"
            );
            assert_eq!(
                refused.to_string(),
                format!(
                    "line 2 has {said:?} in the column `{}`, which holds {}",
                    column.word(),
                    column.holds()
                )
            );
        }
        // A socket says how the network arrives there, and no socket says
        // nothing of it.
        for (socket, tagging) in [("trunk", "-"), ("trunk", "sometimes"), ("-", "untagged")] {
            let text = format!("a\tconsumer\tdhcp\t-\t-\t-\t{socket}\t{tagging}\t-\t-\n");
            assert_eq!(
                Network::read(&text),
                Err(Error::Column {
                    line: 1,
                    column: Column::Tagging,
                    said: tagging.to_owned()
                }),
                "{text:?}"
            );
        }
        // Of several wrong columns, the first in the file's order is said.
        assert_eq!(
            Network::read("a\trouter\tdhcp\t-\t-\t-\ttrunk\tsometimes\t-\t0\n"),
            Err(Error::Column {
                line: 1,
                column: Column::Role,
                said: "router".to_owned()
            })
        );
        assert_eq!(
            Network::read(&saying(3, "4095")).map_err(|refused| refused.to_string()),
            Err(
                "line 1 has \"4095\" in the column `vlan`, which holds a VLAN id, 1 to 4094, \
                 or `-`"
                    .to_owned()
            )
        );
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: boundary -- no input, one byte, a
    /// column short, one too many, one empty. Oracle: specification --
    /// every row writes every column, refused at its line by the column it
    /// misses, its cause said once.
    #[test]
    fn a_line_that_is_no_row_of_ten_columns_is_refused_at_its_line_by_its_column() {
        // A refusal of the form, by its line and why.
        let form = |text: &str| match Network::read(text) {
            Err(Error::Form(refused)) => Some((refused.line(), refused.misfit)),
            Ok(_) | Err(Error::Column { .. }) => None,
        };
        assert_eq!(Network::read(""), Ok(Vec::new()));
        assert_eq!(form("a"), Some((1, Misfit::Missing("role".to_owned()))));
        let nine = "a\tconsumer\tdhcp\t-\t-\t-\t-\t-\t-\n";
        let refused = Network::read(&format!("{ROUTER}{nine}")).expect_err("a column short");
        assert_eq!(
            refused.to_string(),
            "line 3, column 28 has no column `priority`: write it, a tab before it"
        );
        assert!(std::error::Error::source(&refused).is_none());
        assert_eq!(
            form(&(saying(0, "a").replace('\n', "\t-\n"))),
            Some((1, Misfit::Extra("-".to_owned())))
        );
        assert_eq!(
            form(&saying(2, "")),
            Some((1, Misfit::Empty("address".to_owned())))
        );
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: boundary -- a name of a mebibyte.
    /// Oracle: specification -- the format has no bound on a line's length
    /// (the type's documentation says so): the longest line is read and
    /// written back whole, never cut.
    #[test]
    fn a_line_has_no_bound_on_its_length() {
        let name = "n".repeat(1 << 20);
        let text = saying(0, &name);
        assert_eq!(the_one(&text), joined_by_dhcp(&name));
        assert_eq!(written(&[joined_by_dhcp(&name)]), Ok(text));
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: partition. Oracle: specification
    /// -- the networks read are written back as the file held them, a
    /// value as its column says it, and a network no row may hold is
    /// refused, never written as another row.
    #[test]
    fn the_networks_are_written_as_they_are_read() {
        let read = Network::read(ROUTER).expect("read");
        assert_eq!(written(&read), Ok(ROUTER.to_owned()));
        assert_eq!(
            read[0].row().as_deref(),
            Ok("uplink\tconsumer\tdhcp\t-\texposed\t-\tpci-0000:00:10.0\tuntagged\t-\t-")
        );
        let every = Network {
            name: "a\tb".to_owned(),
            role: Role::Consumer,
            address: Address::Pppoe,
            vlan: Vlan::new(7),
            internet: Internet::Outbound,
            range: None,
            socket: Socket::new("trunk".to_owned(), true),
            own_range: Subnet::new(Ipv4Addr::new(192, 168, 1, 0), 24),
            priority: NonZeroU8::new(2),
        };
        assert_eq!(
            every.row().as_deref(),
            Ok("a\\tb\tconsumer\tpppoe\t7\toutbound\t-\ttrunk\ttagged\t192.168.1.0/24\t2")
        );
        assert_eq!(written(&[]), Ok(String::new()));
        assert_eq!(
            written(&[joined_by_dhcp("")]),
            Err(Unwritable::Empty("name"))
        );
        assert_eq!(
            written(&[joined_by_dhcp(" ")]),
            Err(Unwritable::Empty("name"))
        );
        assert_eq!(
            written(&[joined_by_dhcp("#a")]),
            Err(Unwritable::Prose("name"))
        );
    }

    /// Verifies: C-TECHNOLOGIES-1. Technique: boundary -- each value's first
    /// and last admitted and the one past each. Oracle: specification --
    /// 802.1Q's VLAN ids, an IPv4 prefix length, a network's range of a
    /// host beside the machine's, a range's order, and a socket's column
    /// that says `-` for none: a value no column holds is never made.
    #[test]
    fn a_value_no_column_holds_is_never_made() {
        assert_eq!(Vlan::new(0), None);
        assert_eq!(Vlan::new(1).map(Vlan::id), Some(1));
        assert_eq!(Vlan::new(4094).map(Vlan::id), Some(4094));
        assert_eq!(Vlan::new(4095), None);
        let host = Ipv4Addr::new(10, 0, 0, 1);
        let prefixed = Prefixed::new(host, 32).expect("a host alone");
        assert_eq!((prefixed.address(), prefixed.prefix()), (host, 32));
        assert_eq!(Prefixed::new(host, 33), None);
        let pool = Pool::new(host, Ipv4Addr::new(10, 0, 0, 9)).expect("in order");
        assert_eq!(
            (pool.first(), pool.last()),
            (host, Ipv4Addr::new(10, 0, 0, 9))
        );
        assert_eq!(Pool::new(Ipv4Addr::new(10, 0, 0, 9), host), None);
        let first = Ipv4Addr::new(10, 0, 0, 0);
        assert_eq!(Subnet::new(first, 0), None);
        let subnet = Subnet::new(first, 30).expect("a /30");
        assert_eq!((subnet.first(), subnet.prefix()), (first, 30));
        assert_eq!(Subnet::new(first, 31), None);
        assert_eq!(Subnet::new(Ipv4Addr::new(10, 0, 0, 4), 29), None);
        let socket = Socket::new("\t".to_owned(), true).expect("a tab, escaped");
        assert_eq!((socket.name(), socket.tagged()), ("\t", true));
        for unwritten in ["-", "", " "] {
            assert_eq!(
                Socket::new(unwritten.to_owned(), false),
                None,
                "{unwritten:?}"
            );
        }
    }

    /// Any network a networks file can hold: a name and a socket of any
    /// text a column writes -- tabs and backslashes among it, escaped --
    /// and every other value within its bounds.
    fn a_declared_network() -> impl Strategy<Value = Network> {
        let address = any::<u32>().prop_map(Ipv4Addr::from);
        (
            (
                "[a-z][a-z0-9 \t\\\\#-]{0,11}",
                prop_oneof![Just(Role::Provider), Just(Role::Consumer)],
                prop_oneof![
                    Just(Address::Dhcp),
                    Just(Address::Pppoe),
                    (address.clone(), 0u8..=32).prop_map(|(host, prefix)| Address::Fixed(
                        Prefixed::new(host, prefix).expect("a prefix length")
                    )),
                ],
                proptest::option::of((1u16..=4094).prop_map(|id| Vlan::new(id).expect("an id"))),
                proptest::sample::select(Internet::ALL.to_vec()),
            ),
            (
                proptest::option::of((address.clone(), address).prop_map(|(one, other)| {
                    Pool::new(one.min(other), one.max(other)).expect("in order")
                })),
                proptest::option::of(
                    ("[a-z0-9:. \t\\\\-]{1,12}", any::<bool>())
                        .prop_filter_map("a socket", |(name, tagged)| Socket::new(name, tagged)),
                ),
                proptest::option::of((any::<u32>(), 1u8..=30).prop_map(|(bits, prefix)| {
                    Subnet::new(Ipv4Addr::from(bits & !(u32::MAX >> prefix)), prefix)
                        .expect("a network")
                })),
                proptest::option::of(
                    (1u8..=255).prop_map(|place| NonZeroU8::new(place).expect("a place")),
                ),
            ),
        )
            .prop_map(
                |((name, role, address, vlan, internet), (range, socket, own_range, priority))| {
                    Network {
                        name,
                        role,
                        address,
                        vlan,
                        internet,
                        range,
                        socket,
                        own_range,
                        priority,
                    }
                },
            )
    }

    /// A line of words a column may say or not, each a value of its own
    /// column, of another's, or of none.
    fn a_line_of_words() -> impl Strategy<Value = String> {
        let word = proptest::sample::select(vec![
            "-",
            "a",
            "#",
            "\\t",
            "consumer",
            "provider",
            "dhcp",
            "pppoe",
            "10.0.0.1/24",
            "10.0.0.0/30",
            "10.0.0.1-10.0.0.9",
            "4094",
            "0",
            "exposed",
            "outbound",
            "tagged",
            "untagged",
            " ",
        ]);
        proptest::collection::vec(word, 1..12).prop_map(|words| words.join("\t"))
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: C-TECHNOLOGIES-1. Technique: property. Oracle: round trip
        /// -- every networks file written of networks a file can hold is
        /// written, and read back as the same networks, in their order.
        #[test]
        fn what_is_written_is_read_back_as_the_same_networks(
            networks in proptest::collection::vec(a_declared_network(), 0..5),
        ) {
            let text = written(&networks).expect("a network a file holds is written");
            prop_assert_eq!(Network::read(&text), Ok(networks));
        }

        /// Verifies: C-TECHNOLOGIES-1. Technique: property. Oracle: round trip
        /// -- whatever text reads as networks is written back and read
        /// again as the same networks.
        #[test]
        fn whatever_is_read_is_written_and_read_again_as_it_was(
            lines in proptest::collection::vec(a_line_of_words(), 0..4),
        ) {
            let text = lines.join("\n");
            if let Ok(read) = Network::read(&text) {
                let again = written(&read).expect("a network read is written");
                prop_assert_eq!(Network::read(&again), Ok(read));
            }
        }
    }
}
