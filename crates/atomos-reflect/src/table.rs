// SPDX-License-Identifier: Apache-2.0

//! The reflector's table: for each pair of an announcing network and a
//! listening one, what the listener may reach of the announcer -- computed
//! at build time from the firewall's allowances, written by the build's
//! reflector module with [`Table::json`] to its place on the verified root
//! (`/usr/lib/atomos/reflect/table.json`, which the program is given as an
//! argument), and read here by [`read`], one format between the two (as the network
//! plan is between its module and its program).
//!
//! A device sees an announcement only if it may reach what is announced
//! (network-isolation research section 5.1): the table is that "may reach",
//! nothing else. A pair is one way by construction -- the announcer's
//! announcements go to the listener, and the listener's questions to the
//! announcer, never the other way -- and a reflection back needs a pair of
//! its own, which only an allowance the other way makes.
//!
//! A network's name is its interface's, read as the file is read by the
//! one reader of a network card's name ([`InterfaceName::read`]): the
//! table holds an [`InterfaceName`], which the kernel's calls that ask a
//! card's index and bind a socket to it take.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use atomos_interface_name::InterfaceName;
use atomos_ip_address::Prefix;
use serde::{Deserialize, Serialize};

/// The table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Table {
    /// The port the SSDP reflector sends its searches from on an announcing
    /// network, and the answers come back to: the build's, as the firewall
    /// opens it on every announcing network, named once there.
    pub search_port: u16,
    /// The networks the machine provides that take part, each once.
    pub networks: Vec<Network>,
    /// What crosses: each pair once.
    pub pairs: Vec<Pair>,
}

/// A network the reflector hears and speaks on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Network {
    /// Its name, which is its interface's.
    #[serde(serialize_with = "name_written")]
    pub name: InterfaceName,
    /// The machine's own address on it: what the reflector sends from, and
    /// what it never reflects (its own packets, which a loop would be).
    pub address: Ipv4Addr,
    /// Its prefix length: what is "on the link" for it (RFC 6762 section
    /// 11: a response from beyond the link is discarded).
    pub prefix: u8,
    /// The other addresses of its routers, where the machine is a member of
    /// a router pair (decision 0128): the pair's virtual address and the
    /// partner's own. The partner's reflector sends from them, so what is
    /// heard from them is never reflected again -- the two would pass one
    /// announcement back and forth -- and none is a client's. Empty, and
    /// left out of the file, on a machine of no pair.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub routers: Vec<Ipv4Addr>,
}

/// What the clients of `listener` may reach of `announcer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pair {
    /// The network whose announcements are reflected (S).
    pub announcer: String,
    /// The network they are reflected into, and whose questions go to the
    /// announcer (T).
    pub listener: String,
    /// What the listener may reach: any one of these.
    pub reach: Vec<Reach>,
}

/// One allowance: an address, or any of the announcer's, and its ports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reach {
    /// The one address it reaches -- a server's, a client address of the
    /// announcer's network -- or, where absent, any client address of the
    /// announcer's network: a route's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<Ipv4Addr>,
    /// The ports it reaches there.
    pub ports: Ports,
}

/// The ports an allowance reaches: every TCP and UDP port -- a route that
/// names none -- or the ones it names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "PortsWritten", into = "PortsWritten")]
pub enum Ports {
    /// Every TCP and UDP port, written `"every"`.
    Every,
    /// These, at least one, each written as the configuration writes a
    /// port: `"tcp/631"`.
    Listed(BTreeSet<Port>),
}

/// The transport a port is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Transport {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

/// One port of one transport, written as the configuration writes it:
/// `tcp/631`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Port {
    /// Its transport.
    pub transport: Transport,
    /// Its number, never 0.
    pub number: u16,
}

atomos_error::error! {
    /// Why a table cannot be read.
    #[derive(Debug)]
    pub enum Error {
        /// The bytes are no table.
        #[error("the reflector's table is not one: it is no JSON of a table's form")]
        Malformed(#[source] atomos_json::Error),
        /// A search port the reflector cannot take.
        #[error(
            "the reflector's table names the search port {0}: it is neither 0 nor SSDP's or mDNS's own"
        )]
        SearchPort(u16),
        /// A network's name no interface can have, as the one reader of a
        /// network card's name refuses it.
        #[error(
            "the reflector's table names a network {name:?}, which no interface can be called: \
         {refused}"
        )]
        Name {
            /// The name, as the table says it.
            name: String,
            /// Why no interface can be called so.
            refused: atomos_interface_name::Error,
        },
        /// A network declared twice.
        #[error("the reflector's table declares the network {0} twice")]
        Twice(String),
        /// A prefix no network the machine provides has.
        #[error(
            "the reflector's table gives the network {0} a prefix of {1}: a network has one of 8 to 30"
        )]
        Prefix(String, u8),
        /// A pair naming a network the table does not declare.
        #[error("the reflector's table pairs the network {0}, which it does not declare")]
        Undeclared(String),
        /// A pair given twice.
        #[error("the reflector's table gives the pair from {0} to {1} twice")]
        PairTwice(String, String),
        /// A pair that reaches nothing.
        #[error("the reflector's table gives the pair from {0} to {1} no reach")]
        Empty(String, String),
        /// An address that is not a client's of the announcer's network.
        #[error(
            "the reflector's table lets the pair from {0} to {1} reach {2}, which is no client's \
         address on {0}"
        )]
        Host(String, String, Ipv4Addr),
        /// A router's address that is no other host's on its network, or one
        /// given twice.
        #[error(
            "the reflector's table gives {0} the router address {1}, which is no other host's \
         address on {0}, or gives it twice"
        )]
        Router(String, Ipv4Addr),
        /// A pair within one network reaching all of it: the network's clients
        /// reach each other, and nothing is reflected there (isolation `none`).
        #[error(
            "the reflector's table lets {0}'s clients reach the whole of {0}: within a network a \
         pair reaches its servers alone"
        )]
        Whole(String),
    }
}

impl Table {
    /// The table as its file holds it: JSON, indented, in the writer's
    /// order.
    #[must_use]
    pub fn json(&self) -> String {
        // Every value of a table is written by serde's derived or string
        // forms, and JSON takes each; there is no failure to say.
        let mut text = atomos_json::to_string_pretty(self).unwrap_or_default();
        text.push('\n');
        text
    }

    /// The network called `name`.
    #[must_use]
    pub fn network(&self, name: &str) -> Option<&Network> {
        self.networks
            .iter()
            .find(|network| network.name.as_str() == name)
    }

    /// The pairs whose announcer is `network`: where what is heard there is
    /// reflected.
    pub fn listeners_of<'t>(&'t self, network: &'t str) -> impl Iterator<Item = &'t Pair> + 't {
        self.pairs
            .iter()
            .filter(move |pair| pair.announcer == network)
    }

    /// The pairs whose listener is `network`: where a question asked there
    /// is passed on.
    pub fn announcers_of<'t>(&'t self, network: &'t str) -> impl Iterator<Item = &'t Pair> + 't {
        self.pairs
            .iter()
            .filter(move |pair| pair.listener == network)
    }

    /// Whether `address` is one of the machine's own or its pair's, on any
    /// network: a packet from it is a reflector's and is never reflected.
    #[must_use]
    pub fn is_own(&self, address: Ipv4Addr) -> bool {
        self.networks
            .iter()
            .any(|network| network.address == address || network.routers.contains(&address))
    }
}

impl Network {
    /// The machine's own address on it with its prefix length, as the one
    /// vocabulary holds a network (decision 0364): none where the length is
    /// longer than an IPv4 address's.
    fn prefix(&self) -> Option<Prefix> {
        Prefix::new(self.address.into(), self.prefix).ok()
    }

    /// Whether `address` is on this network's link: within its prefix.
    #[must_use]
    pub fn holds(&self, address: Ipv4Addr) -> bool {
        self.prefix()
            .is_some_and(|network| network.contains(address.into()))
    }

    /// Whether `address` may be a client's of it: on the link, neither the
    /// network's own address nor its broadcast, nor a router's.
    #[must_use]
    pub fn is_client_address(&self, address: Ipv4Addr) -> bool {
        self.is_other_host(address) && !self.routers.contains(&address)
    }

    /// Whether `address` is a host's on the link other than the machine:
    /// neither the network's own address nor its broadcast.
    fn is_other_host(&self, address: Ipv4Addr) -> bool {
        let address = IpAddr::V4(address);
        self.prefix().is_some_and(|network| {
            network.contains(address)
                && address != network.address()
                && address != network.network().address()
                && address != network.last()
        })
    }
}

impl Pair {
    /// Whether the listener may reach `port` at `address`, an address on
    /// the announcer's network `announcer`, as `sender` says it: a reach of
    /// one host only by that host itself, never by another device of the
    /// network speaking for it (decision 0284).
    #[must_use]
    pub fn allows(
        &self,
        announcer: &Network,
        sender: Ipv4Addr,
        address: Ipv4Addr,
        port: Port,
    ) -> bool {
        announcer.is_client_address(address)
            && self
                .reach
                .iter()
                .any(|reach| reach.admits(sender, address) && reach.ports.hold(port))
    }

    /// Whether the listener may reach anything at all at `address`, as
    /// `sender` says it: where a name's address record is reflected, whose
    /// services are judged one by one.
    #[must_use]
    pub fn reaches(&self, announcer: &Network, sender: Ipv4Addr, address: Ipv4Addr) -> bool {
        announcer.is_client_address(address)
            && self.reach.iter().any(|reach| reach.admits(sender, address))
    }

    /// The hosts its reaches name, each once, in order: where the
    /// listener's questions go by unicast within a network.
    #[must_use]
    pub fn hosts(&self) -> Vec<Ipv4Addr> {
        let mut hosts: Vec<Ipv4Addr> = self.reach.iter().filter_map(|reach| reach.host).collect();
        hosts.sort_unstable();
        hosts.dedup();
        hosts
    }
}

impl Reach {
    /// Whether it admits what `sender` says of `address`: any device of the
    /// network of a route's reach; of a host's, the host alone, of itself.
    /// A sender's address on a link can be forged, which the isolation of
    /// the port it is on prevents, not the reflector: REQ-NET-258 holds
    /// where that port keeps a device from sending as another -- an atomos
    /// switch's isolated port, or behind a foreign switch that switch's own
    /// guards (the protection matrix's C11, `control-plane-at-the-switch`).
    fn admits(&self, sender: Ipv4Addr, address: Ipv4Addr) -> bool {
        self.host
            .is_none_or(|host| host == address && host == sender)
    }
}

impl Ports {
    /// Whether `port` is among them.
    #[must_use]
    pub fn hold(&self, port: Port) -> bool {
        match self {
            Self::Every => true,
            Self::Listed(listed) => listed.contains(&port),
        }
    }
}

impl Transport {
    /// Its name, as a port is written with it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

impl fmt::Display for Port {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.transport.word(), self.number)
    }
}

impl FromStr for Port {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let unreadable =
            || format!("{text:?} is no port: it is written tcp/<1-65535> or udp/<1-65535>");
        let (transport, number) = text.split_once('/').ok_or_else(unreadable)?;
        let transport = match transport {
            "tcp" => Transport::Tcp,
            "udp" => Transport::Udp,
            _ => return Err(unreadable()),
        };
        // A number as the configuration writes it: digits alone, no sign
        // and no leading zero.
        if number.is_empty()
            || number.starts_with('0')
            || !number.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(unreadable());
        }
        let number = number.parse::<u16>().map_err(|_| unreadable())?;
        Ok(Self { transport, number })
    }
}

/// A table as its file holds it, its networks' names not yet read: what
/// [`read`] reads a [`Table`] from.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TableWritten {
    /// [`Table::search_port`].
    search_port: u16,
    /// [`Table::networks`], each as written.
    networks: Vec<NetworkWritten>,
    /// [`Table::pairs`].
    pairs: Vec<Pair>,
}

/// A network as the file holds it, its name not yet read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkWritten {
    /// Its name, as the file says it.
    name: String,
    /// [`Network::address`].
    address: Ipv4Addr,
    /// [`Network::prefix`].
    prefix: u8,
    /// [`Network::routers`]: none where the file names none.
    #[serde(default)]
    routers: Vec<Ipv4Addr>,
}

impl NetworkWritten {
    /// The network, its name read.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] where its name is no interface's.
    fn read(self) -> Result<Network, Error> {
        let name = InterfaceName::read(self.name.as_bytes()).map_err(|refused| Error::Name {
            name: self.name.clone(),
            refused,
        })?;
        Ok(Network {
            name,
            address: self.address,
            prefix: self.prefix,
            routers: self.routers,
        })
    }
}

/// A network's name as the file holds it: its text.
fn name_written<S: serde::Serializer>(name: &InterfaceName, to: S) -> Result<S::Ok, S::Error> {
    to.serialize_str(name.as_str())
}

/// How [`Ports`] is written: a word or a list.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum PortsWritten {
    Word(String),
    List(Vec<String>),
}

impl TryFrom<PortsWritten> for Ports {
    type Error = String;

    fn try_from(written: PortsWritten) -> Result<Self, Self::Error> {
        match written {
            PortsWritten::Word(word) if word == "every" => Ok(Self::Every),
            PortsWritten::Word(word) => Err(format!(
                "{word:?} is no ports: they are \"every\" or a list of ports"
            )),
            PortsWritten::List(list) if list.is_empty() => {
                Err("an empty list of ports reaches nothing".to_owned())
            }
            PortsWritten::List(list) => {
                let mut ports = BTreeSet::new();
                for written in list {
                    let port: Port = written.parse()?;
                    if !ports.insert(port) {
                        return Err(format!("the port {port} is listed twice"));
                    }
                }
                Ok(Self::Listed(ports))
            }
        }
    }
}

impl From<Ports> for PortsWritten {
    fn from(ports: Ports) -> Self {
        match ports {
            Ports::Every => Self::Word("every".to_owned()),
            Ports::Listed(listed) => Self::List(listed.iter().map(Port::to_string).collect()),
        }
    }
}

/// Reads a table, and refuses one that does not hold together
/// (CONTRIBUTING §5d rule 17).
///
/// # Errors
///
/// [`Error`], naming the first thing that is not as the reflector needs
/// it.
pub fn read(input: &[u8]) -> Result<Table, Error> {
    let written: TableWritten = atomos_json::from_slice(input).map_err(Error::Malformed)?;
    let table = Table {
        search_port: written.search_port,
        networks: written
            .networks
            .into_iter()
            .map(NetworkWritten::read)
            .collect::<Result<_, _>>()?,
        pairs: written.pairs,
    };
    held_together(&table)?;
    Ok(table)
}

/// Every check a read table passes.
fn held_together(table: &Table) -> Result<(), Error> {
    if matches!(
        table.search_port,
        0 | crate::ssdp::PORT | atomos_mdns::browse::PORT
    ) {
        return Err(Error::SearchPort(table.search_port));
    }
    let mut names = BTreeSet::new();
    for network in &table.networks {
        let name = &network.name;
        if !names.insert(name) {
            return Err(Error::Twice(name.to_string()));
        }
        if !(8..=30).contains(&network.prefix) {
            return Err(Error::Prefix(name.to_string(), network.prefix));
        }
        let mut routers = BTreeSet::new();
        for &router in &network.routers {
            if !network.is_other_host(router) || !routers.insert(router) {
                return Err(Error::Router(name.to_string(), router));
            }
        }
    }
    let mut pairs = BTreeSet::new();
    for pair in &table.pairs {
        let (from, to) = (&pair.announcer, &pair.listener);
        let announcer = table
            .network(from)
            .ok_or_else(|| Error::Undeclared(from.clone()))?;
        if table.network(to).is_none() {
            return Err(Error::Undeclared(to.clone()));
        }
        if !pairs.insert((from.as_str(), to.as_str())) {
            return Err(Error::PairTwice(from.clone(), to.clone()));
        }
        if pair.reach.is_empty() {
            return Err(Error::Empty(from.clone(), to.clone()));
        }
        for reach in &pair.reach {
            match reach.host {
                Some(host) if !announcer.is_client_address(host) => {
                    return Err(Error::Host(from.clone(), to.clone(), host));
                }
                None if from == to => return Err(Error::Whole(from.clone())),
                _ => {}
            }
        }
    }
    Ok(())
}
