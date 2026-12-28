// SPDX-License-Identifier: Apache-2.0

//! A socket a machine listens on, keyed as the kernel decides whether two
//! binds overlap (the draft decision on conflict detection, point 1;
//! roadmap M3.165), and that decision itself ([`SocketKey::overlaps`],
//! roadmap M3.163): an internet socket by its network namespace, family,
//! protocol, address or wildcard, bound device, port and how it shares its
//! port (`SO_REUSEADDR` on UDP, `SO_REUSEPORT` with the user whose sockets
//! alone share it), a Unix socket by its path and an abstract one by its
//! name and its type in its network namespace.
//!
//! | Socket | Text after `listen:` |
//! |---|---|
//! | internet | `inet:host:tcp/22:[::]`, `inet:netns=lan:udp/53:192.0.2.1;device=lan0;reuseaddr;reuseport=0` |
//! | Unix | `unix:/run/atomos/x.socket` |
//! | abstract | `abstract:host:stream:/tmp/.X11-unix/X0` |
//!
//! An internet socket's options follow its address in this order, each
//! where it holds: `v6only` (`IPV6_V6ONLY`: an IPv6 wildcard that does not
//! take IPv4's traffic), `device=<name>` (`SO_BINDTODEVICE`), `reuseaddr`
//! (`SO_REUSEADDR`, on UDP alone) and `reuseport=<uid>` (`SO_REUSEPORT`, with
//! the user who owns the socket as the machine's own user namespace numbers
//! it: the kernel compares the owner of the socket's inode, its maker's
//! file-system user or the one `fchown(2)` gave it). An abstract socket's
//! type is `stream`, `dgram` or `seqpacket` (`SOCK_STREAM`, `SOCK_DGRAM`,
//! `SOCK_SEQPACKET`): the kernel keeps the names of each type apart
//! (`unix_abstract_hash`); a path is one file, whatever the type.
//!
//! **A key names a bind the kernel makes.** What the kernel refuses to bind
//! whatever else is bound has no key: an IPv4-mapped address on a socket
//! that takes IPv6 alone (`EINVAL`), a link-local or interface-local IPv6
//! address on no device (`EINVAL`: the device is its scope), a TCP socket on
//! an IPv6 multicast address (`EINVAL`; an IPv4 one it binds). What changes
//! no bind is no part of a key, so that one bind has one key: `v6only` on
//! an address that is neither `::` nor IPv4-mapped (the kernel sets it on
//! every such bind), `SO_REUSEADDR` on a TCP socket (a listening socket's
//! port is shared by `SO_REUSEPORT` alone), the user of a socket that does
//! not share its port.
//!
//! **The overlap rule is the kernel's**, as Linux decides a bind beside
//! another (`inet_csk_bind_conflict` for TCP, `udp_lib_lport_inuse` for
//! UDP, `inet_rcv_saddr_equal` for the addresses of both) and held to it by
//! `tests/overlap.rs`, which binds both sockets of every pair of a domain
//! of keys, and of generated pairs, in network namespaces of its own and
//! compares. Two keys overlap where the second socket's bind (or a TCP
//! socket's `listen`) is refused with `EADDRINUSE` beside the first:
//!
//! - an internet socket where both are in one network namespace, of one
//!   transport and port, on one device or either on none, their addresses
//!   meet (below), and they do not share the port: by `SO_REUSEADDR` on
//!   both of two UDP sockets, whoever owns them, or by `SO_REUSEPORT` on
//!   both with one user;
//! - two addresses meet where both take IPv4's traffic to one address --
//!   an IPv4 address, an IPv4-mapped IPv6 address, `0.0.0.0`,
//!   `::ffff:0.0.0.0` and `::` without `v6only` taking all of it -- or both
//!   take IPv6's to one address, `::` taking all of it;
//! - a Unix socket where the paths are one, and an abstract socket where
//!   the namespaces, the types and the names are one;
//! - never sockets of two classes.
//!
//! Its premises: a device is neither a VRF nor a member of one (an
//! `l3mdev` puts the sockets bound to it in a table of ports of their own);
//! an address is one the machine binds (its own, or a non-local bind it
//! allows): a socket that cannot be bound by itself overlaps nothing; and
//! one view of the file system: a Unix socket's path is the path as the
//! machine's own mount namespace resolves it, so that a path a unit binds
//! in a mount of its own (`PrivateTmp=`) is resolved to that view before it
//! is keyed, and two units that each bind `/tmp/agent.socket` in a `/tmp`
//! of their own are two keys.
//!
//! **A verdict is of two sockets alone.** Among more, the judgement takes
//! every pair (roadmap M3.167), which is stricter than Linux's UDP: its
//! lookup stops at the first socket that shares the port with the new one
//! (`udp_lib_lport_inuse` returns there), and so may bind it beside a third
//! socket it overlaps, as the order of the port's chain falls.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU16;

use crate::name::{DeviceName, Invalid, Line, Name};
use crate::number::decimal;
use crate::path::NormalPath;

/// A transport protocol a port belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Transport {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

impl Transport {
    /// Every transport, once.
    pub const EVERY: [Self; 2] = [Self::Tcp, Self::Udp];

    /// The word a text writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// A port: its transport and its number, never 0 (which asks the kernel
/// for any port, so names none). Its one text is `(tcp|udp)/<1-65535>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Port {
    /// The transport.
    pub transport: Transport,
    /// The number.
    pub number: NonZeroU16,
}

impl Port {
    /// The port `text` spells, strictly `(tcp|udp)/<n>` with `n` from 1 to
    /// 65535 in decimal without a leading zero.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for any other text.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        let refused = |why| Invalid {
            text: text.to_owned(),
            what: "port",
            why,
        };
        let (transport, number) = text
            .split_once('/')
            .ok_or_else(|| refused("it is not (tcp|udp)/<number>"))?;
        let transport = Transport::EVERY
            .into_iter()
            .find(|candidate| candidate.word() == transport)
            .ok_or_else(|| refused("its transport is neither tcp nor udp"))?;
        let number = decimal::<u16>(number)
            .and_then(NonZeroU16::new)
            .ok_or_else(|| {
                refused("its number is not 1 to 65535 in decimal without a leading zero")
            })?;
        Ok(Self { transport, number })
    }
}

impl fmt::Display for Port {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.transport.word(), self.number)
    }
}

/// The network namespace a socket is bound in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NetworkNamespace {
    /// The machine's own, written `host`.
    Host,
    /// A namespace of its own, by its name, written `netns=<name>`.
    Named(Name),
}

/// The address an internet socket is bound to: a family's wildcard
/// (`0.0.0.0`, `::`) or one address, and for the IPv6 wildcard whether the
/// socket takes IPv6 alone (`IPV6_V6ONLY`), which only there changes the
/// bind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Endpoint {
    address: IpAddr,
    only: bool,
}

/// What of one family's traffic a socket's address takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Taken<A> {
    /// None of it.
    Nothing,
    /// The traffic to one address.
    One(A),
    /// All of it: the family's wildcard.
    Every,
}

impl<A: PartialEq> Taken<A> {
    /// Whether two sockets that take `self` and `other` take some traffic
    /// both.
    fn meets(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Nothing, _) | (_, Self::Nothing) => false,
            (Self::Every, _) | (_, Self::Every) => true,
            (Self::One(one), Self::One(another)) => one == another,
        }
    }
}

impl Endpoint {
    /// An IPv4 address.
    #[must_use]
    pub const fn ipv4(address: Ipv4Addr) -> Self {
        Self {
            address: IpAddr::V4(address),
            only: false,
        }
    }

    /// An IPv6 address, taking IPv6 alone where `only` says so and it
    /// changes the bind: on `::`. On any other address the kernel makes the
    /// socket take IPv6 alone by itself, and `only` says nothing.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for an IPv4-mapped address taking IPv6 alone, which the
    /// kernel never binds (ipv6(7), `EINVAL`).
    pub fn ipv6(address: Ipv6Addr, only: bool) -> Result<Self, Invalid> {
        if only && address.to_ipv4_mapped().is_some() {
            return Err(Invalid {
                text: format!("[{address}];v6only"),
                what: "socket address",
                why: "an IPv4-mapped address is never bound by a socket that takes IPv6 alone",
            });
        }
        Ok(Self {
            address: IpAddr::V6(address),
            only: only && address.is_unspecified(),
        })
    }

    /// The address.
    #[must_use]
    pub const fn address(&self) -> IpAddr {
        self.address
    }

    /// Whether the socket takes IPv6 alone.
    #[must_use]
    pub const fn only(&self) -> bool {
        self.only
    }

    /// What of IPv4's traffic a socket bound to it takes: an IPv4-mapped
    /// address is IPv4's to the kernel, and `::` without `IPV6_V6ONLY`
    /// takes all of IPv4's too.
    fn ipv4_traffic(&self) -> Taken<Ipv4Addr> {
        let one = |address: Ipv4Addr| {
            if address.is_unspecified() {
                Taken::Every
            } else {
                Taken::One(address)
            }
        };
        match self.address {
            IpAddr::V4(address) => one(address),
            IpAddr::V6(address) => match address.to_ipv4_mapped() {
                Some(mapped) => one(mapped),
                None if address.is_unspecified() && !self.only => Taken::Every,
                None => Taken::Nothing,
            },
        }
    }

    /// What of IPv6's traffic a socket bound to it takes.
    fn ipv6_traffic(&self) -> Taken<Ipv6Addr> {
        match self.address {
            IpAddr::V4(_) => Taken::Nothing,
            IpAddr::V6(address) if address.is_unspecified() => Taken::Every,
            IpAddr::V6(address) if address.to_ipv4_mapped().is_some() => Taken::Nothing,
            IpAddr::V6(address) => Taken::One(address),
        }
    }

    /// Whether two sockets bound to `self` and `other` take some traffic
    /// both, as `inet_rcv_saddr_equal` decides it.
    fn meets(&self, other: &Self) -> bool {
        self.ipv4_traffic().meets(&other.ipv4_traffic())
            || self.ipv6_traffic().meets(&other.ipv6_traffic())
    }

    /// Whether the address is bound on a device alone: a link-local
    /// unicast or a link-local or interface-local multicast address, whose
    /// scope the device is (`__ipv6_addr_needs_scope_id`).
    fn scoped(&self) -> bool {
        match self.address {
            IpAddr::V4(_) => false,
            IpAddr::V6(address) => {
                address.is_unicast_link_local()
                    || (address.is_multicast() && matches!(address.segments()[0] & 0xf, 1 | 2))
            }
        }
    }
}

/// How an internet socket shares its port with another bound beside it
/// (socket(7)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Sharing {
    /// `SO_REUSEADDR`, on a UDP socket: it shares the port with every UDP
    /// socket that sets it too, whoever owns it.
    pub reuse_address: bool,
    /// `SO_REUSEPORT`, with the user whose sockets alone share the port.
    pub reuse_port: Option<u32>,
}

/// An internet socket, by everything the kernel compares when it binds one
/// beside another; made only as the kernel binds one (the module's
/// introduction).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InetSocket {
    namespace: NetworkNamespace,
    port: Port,
    endpoint: Endpoint,
    device: Option<DeviceName>,
    sharing: Sharing,
}

impl InetSocket {
    /// The socket bound in `namespace` to `port` at `endpoint`, on `device`
    /// where it names one, sharing its port as `sharing` says.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a socket the kernel never binds or a sharing that
    /// changes nothing: a link-local or interface-local IPv6 address on no
    /// device, a TCP socket on an IPv6 multicast address, and
    /// `SO_REUSEADDR` on a TCP socket, which shares no listening socket's
    /// port.
    pub fn new(
        namespace: NetworkNamespace,
        port: Port,
        endpoint: Endpoint,
        device: Option<DeviceName>,
        sharing: Sharing,
    ) -> Result<Self, Invalid> {
        let socket = Self {
            namespace,
            port,
            endpoint,
            device,
            sharing,
        };
        let refused = |why| {
            Err(Invalid {
                text: format!("inet:{socket}"),
                what: "socket key",
                why,
            })
        };
        if socket.endpoint.scoped() && socket.device.is_none() {
            return refused("a link-local or interface-local IPv6 address is bound on a device");
        }
        let tcp = socket.port.transport == Transport::Tcp;
        if tcp && matches!(socket.endpoint.address, IpAddr::V6(address) if address.is_multicast()) {
            return refused("a TCP socket is never bound to an IPv6 multicast address");
        }
        if socket.sharing.reuse_address && tcp {
            return refused("reuseaddr shares no listening TCP socket's port, and is said of UDP");
        }
        Ok(socket)
    }

    /// Its network namespace.
    #[must_use]
    pub fn namespace(&self) -> &NetworkNamespace {
        &self.namespace
    }

    /// Its transport and port.
    #[must_use]
    pub const fn port(&self) -> Port {
        self.port
    }

    /// Its family and address.
    #[must_use]
    pub const fn endpoint(&self) -> Endpoint {
        self.endpoint
    }

    /// The device it is bound to, where it is (`SO_BINDTODEVICE`, or a
    /// link-local address's scope).
    #[must_use]
    pub fn device(&self) -> Option<&DeviceName> {
        self.device.as_ref()
    }

    /// How it shares its port.
    #[must_use]
    pub const fn sharing(&self) -> Sharing {
        self.sharing
    }

    /// Whether it and `other` share their port, where both would take it.
    fn shares_with(&self, other: &Self) -> bool {
        (self.sharing.reuse_address && other.sharing.reuse_address)
            || matches!(
                (self.sharing.reuse_port, other.sharing.reuse_port),
                (Some(user), Some(another)) if user == another
            )
    }

    /// Whether it and `other` cannot both be bound (the module's
    /// introduction).
    fn overlaps(&self, other: &Self) -> bool {
        self.namespace == other.namespace
            && self.port == other.port
            && match (&self.device, &other.device) {
                (Some(device), Some(another)) => device == another,
                _ => true,
            }
            && self.endpoint.meets(&other.endpoint)
            && !self.shares_with(other)
    }
}

impl fmt::Display for InetSocket {
    /// Its text after `inet:`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}:{}:", self.namespace, self.port)?;
        match self.endpoint.address() {
            IpAddr::V4(address) => write!(formatter, "{address}")?,
            IpAddr::V6(address) => write!(formatter, "[{address}]")?,
        }
        if self.endpoint.only() {
            formatter.write_str(";v6only")?;
        }
        if let Some(device) = &self.device {
            write!(formatter, ";device={device}")?;
        }
        if self.sharing.reuse_address {
            formatter.write_str(";reuseaddr")?;
        }
        if let Some(user) = self.sharing.reuse_port {
            write!(formatter, ";reuseport={user}")?;
        }
        Ok(())
    }
}

/// A Unix socket's path: a [`NormalPath`] of at most 107 bytes, which a
/// socket's address holds with its terminating zero (`sun_path`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SocketPath(NormalPath);

impl SocketPath {
    /// The socket's path `text` spells.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a text that is no absolute path in its one spelling
    /// or is longer than 107 bytes in its normal form.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        let refused = |why| Invalid {
            text: text.to_owned(),
            what: "socket path",
            why,
        };
        let path = NormalPath::read(text).map_err(|error| refused(error.why))?;
        if path.text().len() > 107 {
            return Err(refused("it is longer than 107 bytes"));
        }
        Ok(Self(path))
    }

    /// The path.
    #[must_use]
    pub fn path(&self) -> &NormalPath {
        &self.0
    }
}

/// An abstract socket's name: one to 107 bytes, without the leading zero
/// byte that makes it abstract, and no control character.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AbstractName(Line);

impl AbstractName {
    /// The abstract name `text` is.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for an empty text, one longer than 107 bytes or one
    /// with a control character.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        let line = Line::read(text)?;
        if text.is_empty() || text.len() > 107 {
            return Err(Invalid {
                text: text.to_owned(),
                what: "abstract socket name",
                why: "it is empty or longer than 107 bytes",
            });
        }
        Ok(Self(line))
    }

    /// The name.
    #[must_use]
    pub fn text(&self) -> &str {
        self.0.text()
    }
}

/// The type of a Unix socket in the abstract namespace, whose names the
/// kernel keeps apart for each type (socket(2)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnixType {
    /// `SOCK_STREAM`, written `stream`.
    Stream,
    /// `SOCK_DGRAM`, written `dgram`.
    Datagram,
    /// `SOCK_SEQPACKET`, written `seqpacket`.
    SequencedPacket,
}

impl UnixType {
    /// Every type, once.
    pub const EVERY: [Self; 3] = [Self::Stream, Self::Datagram, Self::SequencedPacket];

    /// The word a text writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Stream => "stream",
            Self::Datagram => "dgram",
            Self::SequencedPacket => "seqpacket",
        }
    }
}

/// A socket listened on, by everything the kernel compares when it binds
/// one beside another.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SocketKey {
    /// An internet socket.
    Inet(InetSocket),
    /// A Unix socket in the file system.
    Unix(SocketPath),
    /// An abstract Unix socket, by its name and type in its network
    /// namespace.
    Abstract {
        /// Its network namespace.
        namespace: NetworkNamespace,
        /// Its type.
        kind: UnixType,
        /// Its name.
        name: AbstractName,
    },
}

impl SocketKey {
    /// The socket a firewall's opening of `port` admits traffic to, and the
    /// one a program binds that answers on `port` on every address the
    /// machine has: the port on `::` of the machine's own namespace, taking
    /// both families, on no device and sharing nothing.
    #[must_use]
    pub fn opened(port: Port) -> Self {
        Self::Inet(InetSocket {
            namespace: NetworkNamespace::Host,
            port,
            endpoint: Endpoint {
                address: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                only: false,
            },
            device: None,
            sharing: Sharing::default(),
        })
    }

    /// Whether a socket bound as `self` and one bound as `other` cannot
    /// both be bound: the kernel refuses the later of the two with
    /// `EADDRINUSE`, whichever it is (the module's introduction).
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Inet(socket), Self::Inet(another)) => socket.overlaps(another),
            (Self::Unix(path), Self::Unix(another)) => path == another,
            (
                Self::Abstract {
                    namespace,
                    kind,
                    name,
                },
                Self::Abstract {
                    namespace: other_namespace,
                    kind: other_kind,
                    name: other_name,
                },
            ) => namespace == other_namespace && kind == other_kind && name == other_name,
            _ => false,
        }
    }

    /// The key `text` spells, as the module's table writes it.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a text that spells no key.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        let refused = |why| Invalid {
            text: text.to_owned(),
            what: "socket key",
            why,
        };
        let (class, rest) = text
            .split_once(':')
            .ok_or_else(|| refused("it names no class of socket"))?;
        match class {
            "unix" => Ok(Self::Unix(SocketPath::read(rest)?)),
            "abstract" => {
                let mut fields = rest.splitn(3, ':');
                let (Some(namespace), Some(kind), Some(name)) =
                    (fields.next(), fields.next(), fields.next())
                else {
                    return Err(refused("it is not abstract:<namespace>:<type>:<name>"));
                };
                Ok(Self::Abstract {
                    namespace: namespace_of(namespace).ok_or_else(|| refused(NAMESPACE))?,
                    kind: UnixType::EVERY
                        .into_iter()
                        .find(|candidate| candidate.word() == kind)
                        .ok_or_else(|| {
                            refused("its type is none of stream, dgram and seqpacket")
                        })?,
                    name: AbstractName::read(name)?,
                })
            }
            "inet" => inet(rest).map_err(|why| match why {
                Refusal::Key(why) => refused(why),
                Refusal::Part(invalid) => invalid,
            }),
            _ => Err(refused("its class is none of inet, unix and abstract")),
        }
    }

    /// The address the key binds, for an internet socket.
    #[must_use]
    pub fn address(&self) -> Option<IpAddr> {
        match self {
            Self::Inet(socket) => Some(socket.endpoint.address()),
            Self::Unix(_) | Self::Abstract { .. } => None,
        }
    }
}

/// Why an internet socket's text is refused: the key as a whole, or one of
/// its parts as that part's reader says.
enum Refusal {
    /// What is wrong with the key.
    Key(&'static str),
    /// A part that is no value of its type.
    Part(Invalid),
}

impl From<Invalid> for Refusal {
    fn from(invalid: Invalid) -> Self {
        Self::Part(invalid)
    }
}

/// The internet socket `rest`, the text after `inet:`, spells.
fn inet(rest: &str) -> Result<SocketKey, Refusal> {
    let mut fields = rest.splitn(3, ':');
    let (Some(namespace), Some(port), Some(rest)) = (fields.next(), fields.next(), fields.next())
    else {
        return Err(Refusal::Key("it is not inet:<namespace>:<port>:<address>"));
    };
    let namespace = namespace_of(namespace).ok_or(Refusal::Key(NAMESPACE))?;
    let port = Port::read(port)?;
    let mut options = rest.split(';');
    let address = options.next().unwrap_or_default();
    let mut options = options.peekable();
    let only = options.next_if_eq(&"v6only").is_some();
    let device = match options.next_if(|option| option.starts_with("device=")) {
        Some(option) => Some(DeviceName::read(&option["device=".len()..])?),
        None => None,
    };
    let reuse_address = options.next_if_eq(&"reuseaddr").is_some();
    let reuse_port = match options.next_if(|option| option.starts_with("reuseport=")) {
        Some(option) => Some(
            decimal::<u32>(&option["reuseport=".len()..])
                .ok_or(Refusal::Key("its reuseport names no user identifier"))?,
        ),
        None => None,
    };
    if options.next().is_some() {
        return Err(Refusal::Key(
            "an option is unknown, repeated or out of the order v6only, device, reuseaddr, reuseport",
        ));
    }
    let endpoint = match address
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
    {
        Some(inner) => {
            let address: Ipv6Addr = inner
                .parse()
                .map_err(|_| Refusal::Key("its IPv6 address cannot be read"))?;
            let endpoint =
                Endpoint::ipv6(address, only).map_err(|invalid| Refusal::Key(invalid.why))?;
            if only && !endpoint.only() {
                return Err(Refusal::Key("v6only is said only of ::"));
            }
            endpoint
        }
        None if !only => Endpoint::ipv4(
            address
                .parse()
                .map_err(|_| Refusal::Key("its IPv4 address cannot be read"))?,
        ),
        None => return Err(Refusal::Key("an IPv4 socket is not v6only")),
    };
    InetSocket::new(
        namespace,
        port,
        endpoint,
        device,
        Sharing {
            reuse_address,
            reuse_port,
        },
    )
    .map(SocketKey::Inet)
    .map_err(|invalid| Refusal::Key(invalid.why))
}

/// Why a namespace's text is refused.
const NAMESPACE: &str = "its network namespace is neither host nor netns=<name>";

/// The network namespace `text` spells.
fn namespace_of(text: &str) -> Option<NetworkNamespace> {
    match text {
        "host" => Some(NetworkNamespace::Host),
        _ => text
            .strip_prefix("netns=")
            .and_then(|name| Name::read(name).ok())
            .map(NetworkNamespace::Named),
    }
}

impl fmt::Display for NetworkNamespace {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host => formatter.write_str("host"),
            Self::Named(name) => write!(formatter, "netns={name}"),
        }
    }
}

impl fmt::Display for SocketKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unix(path) => write!(formatter, "unix:{}", path.path()),
            Self::Abstract {
                namespace,
                kind,
                name,
            } => {
                write!(
                    formatter,
                    "abstract:{namespace}:{}:{}",
                    kind.word(),
                    name.text()
                )
            }
            Self::Inet(socket) => write!(formatter, "inet:{socket}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::num::NonZeroU16;

    use proptest::prelude::*;

    use super::{
        AbstractName, Endpoint, InetSocket, NetworkNamespace, Port, Sharing, SocketKey, SocketPath,
        Transport, UnixType,
    };
    use crate::name::{DeviceName, Name};

    /// Verifies: REQ-RESOURCE-3. Technique: boundary value analysis (0, 1,
    /// 65535, 65536) and partition over the text (a sign, a leading zero,
    /// another transport). Oracle: specification (the pluginboundary study's
    /// rule, its report's §10).
    #[test]
    fn a_port_is_read_strictly_as_its_transport_and_a_number_from_1_to_65535() {
        for (text, transport, number) in [
            ("tcp/1", Transport::Tcp, 1),
            ("udp/65535", Transport::Udp, 65535),
            ("tcp/22", Transport::Tcp, 22),
        ] {
            let port =
                Port::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!((port.transport, port.number.get()), (transport, number));
            assert_eq!(port.to_string(), text);
        }
        let number = "its number is not 1 to 65535 in decimal without a leading zero";
        let cases = [
            ("tcp/0", number),
            ("tcp/65536", number),
            ("tcp/022", number),
            ("tcp/+22", number),
            ("tcp/", number),
            ("sctp/1", "its transport is neither tcp nor udp"),
            ("TCP/1", "its transport is neither tcp nor udp"),
            ("22", "it is not (tcp|udp)/<number>"),
        ];
        for (text, why) in cases {
            assert_eq!(
                Port::read(text).map_err(|error| error.why),
                Err(why),
                "{text}"
            );
        }
    }

    fn port(transport: Transport, number: u16) -> Port {
        Port {
            transport,
            number: NonZeroU16::new(number).unwrap_or(NonZeroU16::MIN),
        }
    }

    fn name(text: &str) -> Name {
        Name::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn device(text: &str) -> DeviceName {
        DeviceName::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn v6(address: Ipv6Addr, only: bool) -> Endpoint {
        Endpoint::ipv6(address, only)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn key(text: &str) -> SocketKey {
        SocketKey::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn inet(
        namespace: NetworkNamespace,
        port: Port,
        endpoint: Endpoint,
        device: Option<DeviceName>,
        sharing: Sharing,
    ) -> SocketKey {
        SocketKey::Inet(
            InetSocket::new(namespace, port, endpoint, device, sharing)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        )
    }

    /// One key of every kind and option, with the text the module's table
    /// gives it.
    fn every() -> Vec<(SocketKey, &'static str)> {
        vec![
            (
                SocketKey::opened(port(Transport::Tcp, 22)),
                "inet:host:tcp/22:[::]",
            ),
            (
                inet(
                    NetworkNamespace::Named(name("lan")),
                    port(Transport::Udp, 53),
                    Endpoint::ipv4(Ipv4Addr::new(192, 0, 2, 1)),
                    Some(device("lan0")),
                    Sharing {
                        reuse_address: true,
                        reuse_port: Some(0),
                    },
                ),
                "inet:netns=lan:udp/53:192.0.2.1;device=lan0;reuseaddr;reuseport=0",
            ),
            (
                inet(
                    NetworkNamespace::Host,
                    port(Transport::Udp, 5353),
                    v6(Ipv6Addr::UNSPECIFIED, true),
                    None,
                    Sharing {
                        reuse_address: false,
                        reuse_port: Some(4_294_967_295),
                    },
                ),
                "inet:host:udp/5353:[::];v6only;reuseport=4294967295",
            ),
            (
                inet(
                    NetworkNamespace::Host,
                    port(Transport::Udp, 5353),
                    v6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), false),
                    None,
                    Sharing::default(),
                ),
                "inet:host:udp/5353:[2001:db8::1]",
            ),
            (
                inet(
                    NetworkNamespace::Host,
                    port(Transport::Udp, 5353),
                    v6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb), false),
                    Some(device("eth0")),
                    Sharing {
                        reuse_address: true,
                        reuse_port: None,
                    },
                ),
                "inet:host:udp/5353:[ff02::fb];device=eth0;reuseaddr",
            ),
            (
                inet(
                    NetworkNamespace::Host,
                    port(Transport::Udp, 67),
                    Endpoint::ipv4(Ipv4Addr::UNSPECIFIED),
                    Some(device("eth0")),
                    Sharing::default(),
                ),
                "inet:host:udp/67:0.0.0.0;device=eth0",
            ),
            (
                SocketKey::Unix(
                    SocketPath::read("/run/atomos/x.socket")
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                ),
                "unix:/run/atomos/x.socket",
            ),
            (
                SocketKey::Abstract {
                    namespace: NetworkNamespace::Host,
                    kind: UnixType::Stream,
                    name: AbstractName::read("/tmp/.X11-unix/X0")
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                },
                "abstract:host:stream:/tmp/.X11-unix/X0",
            ),
            (
                SocketKey::Abstract {
                    namespace: NetworkNamespace::Named(name("n")),
                    kind: UnixType::Datagram,
                    name: AbstractName::read("a:b")
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                },
                "abstract:netns=n:dgram:a:b",
            ),
            (
                SocketKey::Abstract {
                    namespace: NetworkNamespace::Host,
                    kind: UnixType::SequencedPacket,
                    name: AbstractName::read("a")
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                },
                "abstract:host:seqpacket:a",
            ),
        ]
    }

    /// Verifies: REQ-RESOURCE-1, REQ-RESOURCE-13. Technique: partition, every
    /// variant and option. Oracle: specification (the table) and relation
    /// (the round trip).
    #[test]
    fn every_socket_key_has_the_text_the_table_gives_and_reads_back_as_itself() {
        // Oracle: the module's table, both ways.
        for (key, text) in every() {
            assert_eq!(key.to_string(), text);
            assert_eq!(SocketKey::read(text), Ok(key), "{text}");
        }
    }

    /// Verifies: REQ-RESOURCE-1. Technique: partition over the parts of an
    /// internet socket's key. Oracle: specification (the key is what it was
    /// made of).
    #[test]
    fn an_internet_socket_says_what_it_was_made_of() {
        let made = InetSocket::new(
            NetworkNamespace::Named(name("lan")),
            port(Transport::Udp, 547),
            v6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1), false),
            Some(device("lan0")),
            Sharing {
                reuse_address: true,
                reuse_port: Some(7),
            },
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(made.namespace(), &NetworkNamespace::Named(name("lan")));
        assert_eq!(made.port(), port(Transport::Udp, 547));
        assert_eq!(
            made.endpoint().address(),
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1))
        );
        assert_eq!(made.device(), Some(&device("lan0")));
        assert_eq!(
            made.sharing(),
            Sharing {
                reuse_address: true,
                reuse_port: Some(7),
            }
        );
    }

    /// Verifies: REQ-RESOURCE-1. Technique: metamorphic -- two spellings of one
    /// address. Oracle: relation.
    #[test]
    fn a_key_holds_its_address_in_its_one_spelling() {
        // Metamorphic: a second spelling of one address is one key.
        // Oracle: RFC 5952's text of an IPv6 address.
        let held = key("inet:host:tcp/22:[2001:0db8:0:0::1]");
        assert_eq!(held.to_string(), "inet:host:tcp/22:[2001:db8::1]");
        assert_eq!(
            held.address(),
            Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)))
        );
        assert_eq!(
            SocketKey::read("inet:host:tcp/22:10.0.0.1").map(|key| key.address()),
            Ok(Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))))
        );
        assert_eq!(
            SocketKey::read("unix:/lib/x").map(|key| key.address()),
            Ok(None)
        );
        assert_eq!(
            SocketKey::read("unix:/lib/x").map(|key| key.to_string()),
            Ok("unix:/usr/lib/x".to_owned())
        );
    }

    /// Verifies: REQ-RESOURCE-1, REQ-RESOURCE-20. Technique: decision table
    /// over the IPv6 addresses -- the wildcard, an IPv4-mapped address, a
    /// specific one, the loopback -- and `IPV6_V6ONLY` set or not. Oracle:
    /// specification (ipv6(7): `IPV6_V6ONLY` decides whether `::` takes
    /// IPv4's traffic; Linux's `__inet6_bind` refuses an IPv4-mapped
    /// address on a socket that takes IPv6 alone with `EINVAL`, and sets it
    /// on every bind to another address, so that there it is no part of the
    /// key).
    #[test]
    fn v6only_is_part_of_a_key_only_where_it_changes_the_bind() {
        let mapped = Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped();
        let specific = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        for (address, kept) in [
            (Ipv6Addr::UNSPECIFIED, true),
            (specific, false),
            (Ipv6Addr::LOCALHOST, false),
        ] {
            assert_eq!(v6(address, true).only(), kept, "{address}");
            assert!(!v6(address, false).only(), "{address}");
            assert_eq!(v6(address, true).address(), IpAddr::V6(address));
        }
        assert_eq!(v6(specific, true), v6(specific, false), "one bind, one key");
        assert!(!v6(mapped, false).only());
        assert_eq!(
            Endpoint::ipv6(mapped, true).map_err(|error| (error.text, error.why)),
            Err((
                "[::ffff:192.0.2.1];v6only".to_owned(),
                "an IPv4-mapped address is never bound by a socket that takes IPv6 alone"
            ))
        );
        for (text, why) in [
            (
                "inet:host:tcp/22:[2001:db8::1];v6only",
                "v6only is said only of ::",
            ),
            ("inet:host:tcp/22:[::1];v6only", "v6only is said only of ::"),
            (
                "inet:host:tcp/22:[::ffff:192.0.2.1];v6only",
                "an IPv4-mapped address is never bound by a socket that takes IPv6 alone",
            ),
        ] {
            assert_eq!(
                SocketKey::read(text).map_err(|error| error.why),
                Err(why),
                "{text}"
            );
        }
        assert_eq!(
            key("inet:host:tcp/22:[::];v6only").to_string(),
            "inet:host:tcp/22:[::];v6only"
        );
    }

    /// Verifies: REQ-RESOURCE-20. Technique: partition over the scopes of
    /// IPv6 addresses -- link-local unicast, interface-local and
    /// link-local multicast, which are bound on a device alone, and
    /// site-local and global multicast, global unicast, which are not --
    /// each with a device and without. Oracle: specification (Linux's
    /// `__ipv6_addr_needs_scope_id`, and `__inet6_bind`'s `EINVAL` for a
    /// scoped address on no device).
    #[test]
    fn a_link_local_address_is_bound_on_a_device_alone() {
        let refused = "a link-local or interface-local IPv6 address is bound on a device";
        for (address, scoped) in [
            ("fe80::1", true),
            ("febf::1", true),
            ("ff01::1", true),
            ("ff02::fb", true),
            ("ff12::1", true),
            ("ff05::1", false),
            ("ff0e::1", false),
            ("fec0::1", false),
            ("2001:db8::1", false),
            ("::1", false),
        ] {
            let bare = format!("inet:host:udp/5353:[{address}]");
            let on = format!("{bare};device=eth0");
            assert_eq!(
                SocketKey::read(&bare).map_err(|error| (error.text, error.why)),
                if scoped {
                    Err((bare.clone(), refused))
                } else {
                    Ok(key(&bare))
                },
                "{address}"
            );
            assert_eq!(key(&on).to_string(), on);
        }
    }

    /// Verifies: REQ-RESOURCE-20. Technique: partition over the transports
    /// with `SO_REUSEADDR` set, and over the multicast addresses of both
    /// families a TCP socket is bound to. Oracle: specification (Linux's
    /// `inet_bind_conflict` lets `SO_REUSEADDR` share a port only with a
    /// socket that does not listen, so on a listening TCP socket it changes
    /// nothing; `udp_lib_lport_inuse` shares a UDP port between two sockets
    /// that set it).
    #[test]
    fn reuseaddr_is_said_of_udp_alone_and_tcp_is_bound_to_no_ipv6_group() {
        // Oracle: as above; and `__inet6_bind` refuses a stream socket on
        // an IPv6 multicast address (`EINVAL`), where `__inet_bind` binds
        // one on an IPv4 group.
        for (text, refused) in [
            ("inet:host:tcp/80:[ff02::fb];device=eth0", true),
            ("inet:host:tcp/80:[ff05::1]", true),
            ("inet:host:udp/80:[ff05::1]", false),
            ("inet:host:tcp/80:224.0.0.251", false),
            ("inet:host:tcp/80:[::ffff:224.0.0.251]", false),
        ] {
            assert_eq!(
                SocketKey::read(text).map_err(|error| error.why),
                if refused {
                    Err("a TCP socket is never bound to an IPv6 multicast address")
                } else {
                    Ok(key(text))
                },
                "{text}"
            );
        }
        assert_eq!(
            SocketKey::read("inet:host:tcp/80:[::];reuseaddr").map_err(|error| error.why),
            Err("reuseaddr shares no listening TCP socket's port, and is said of UDP")
        );
        assert_eq!(
            key("inet:host:udp/80:[::];reuseaddr").to_string(),
            "inet:host:udp/80:[::];reuseaddr"
        );
    }

    /// Verifies: REQ-RESOURCE-2, REQ-RESOURCE-3. Technique: syntax, each
    /// part of the key mutated once. Oracle: specification.
    #[test]
    fn a_text_that_spells_no_socket_key_is_refused_saying_why() {
        let order = "an option is unknown, repeated or out of the order v6only, device, reuseaddr, reuseport";
        let cases = [
            ("inet", "it names no class of socket"),
            ("tcp:22", "its class is none of inet, unix and abstract"),
            (
                "inet:host:tcp/22",
                "it is not inet:<namespace>:<port>:<address>",
            ),
            (
                "inet:lan:tcp/22:[::]",
                "its network namespace is neither host nor netns=<name>",
            ),
            (
                "inet:netns=a b:tcp/22:[::]",
                "its network namespace is neither host nor netns=<name>",
            ),
            (
                "inet:host:tcp/0:[::]",
                "its number is not 1 to 65535 in decimal without a leading zero",
            ),
            ("inet:host:tcp/22:[::1", "its IPv4 address cannot be read"),
            ("inet:host:tcp/22:[x]", "its IPv6 address cannot be read"),
            (
                "inet:host:tcp/22:localhost",
                "its IPv4 address cannot be read",
            ),
            (
                "inet:host:tcp/22:0.0.0.0;v6only",
                "an IPv4 socket is not v6only",
            ),
            (
                "inet:host:tcp/22:[::];reuseport=-1",
                "its reuseport names no user identifier",
            ),
            ("inet:host:tcp/22:[::];reuseport=0;v6only", order),
            ("inet:host:udp/22:[::];reuseport=0;reuseaddr", order),
            ("inet:host:udp/22:[::];reuseaddr;device=lo", order),
            ("inet:host:tcp/22:[::];reuse=0", order),
            ("inet:host:tcp/22:[::];zone=lan", order),
            (
                "inet:host:tcp/22:[::];device=a/b",
                "it is not one to 15 letters, digits and _.+@-, nor ., .., all, default or a number",
            ),
            (
                "abstract:host:stream",
                "it is not abstract:<namespace>:<type>:<name>",
            ),
            (
                "abstract:x:stream:y",
                "its network namespace is neither host nor netns=<name>",
            ),
            (
                "abstract:host:raw:y",
                "its type is none of stream, dgram and seqpacket",
            ),
            (
                "abstract:host:STREAM:y",
                "its type is none of stream, dgram and seqpacket",
            ),
            (
                "abstract:host:stream:",
                "it is empty or longer than 107 bytes",
            ),
            (
                "abstract:host:stream:a\u{7}",
                "it holds a control character or a line separator",
            ),
            ("unix:run/x", "it does not start with /"),
        ];
        for (text, why) in cases {
            assert_eq!(
                SocketKey::read(text).map_err(|error| error.why),
                Err(why),
                "{text}"
            );
        }
    }

    /// Verifies: REQ-RESOURCE-2. Technique: boundary value analysis (107 bytes,
    /// 108). Oracle: specification (unix(7), `sun_path`).
    #[test]
    fn a_unix_socket_s_path_and_an_abstract_name_fit_a_socket_s_address() {
        // Boundary: 107 bytes and 108, the size of `sun_path` less its
        // terminating zero. Oracle: unix(7).
        let longest = format!("/{}", "s".repeat(106));
        assert!(SocketPath::read(&longest).is_ok());
        assert_eq!(
            SocketPath::read(&format!("{longest}s")).map_err(|error| error.why),
            Err("it is longer than 107 bytes")
        );
        assert!(AbstractName::read(&"a".repeat(107)).is_ok());
        assert!(AbstractName::read(&"a".repeat(108)).is_err());
    }

    /// Whether the keys `one` and `another` spell overlap, asked both ways,
    /// which must agree.
    fn overlap(one: &str, another: &str) -> bool {
        let (one, another) = (key(one), key(another));
        let verdict = one.overlaps(&another);
        assert_eq!(another.overlaps(&one), verdict, "{one} and {another}");
        verdict
    }

    /// Verifies: REQ-RESOURCE-21. Technique: decision table over the
    /// addresses of two sockets of one port -- each family's wildcard,
    /// `::` taking IPv6 alone, a specific address of either family, an
    /// IPv4-mapped one and the mapped wildcard. Oracle: specification
    /// (Linux's `inet_rcv_saddr_equal` with wildcards matched, as ipv6(7)
    /// describes `IPV6_V6ONLY`); `tests/overlap.rs` holds the same to the
    /// kernel itself.
    #[test]
    fn two_addresses_overlap_where_both_take_some_of_one_family_s_traffic() {
        let at = |address: &str| format!("inet:host:tcp/80:{address}");
        let cases = [
            ("0.0.0.0", "0.0.0.0", true),
            ("0.0.0.0", "192.0.2.1", true),
            ("192.0.2.1", "192.0.2.1", true),
            ("192.0.2.1", "192.0.2.2", false),
            ("0.0.0.0", "[::]", true),
            ("192.0.2.1", "[::]", true),
            ("0.0.0.0", "[::];v6only", false),
            ("192.0.2.1", "[::];v6only", false),
            ("[::]", "[::];v6only", true),
            ("[::];v6only", "[::];v6only", true),
            ("[::]", "[2001:db8::1]", true),
            ("[::];v6only", "[2001:db8::1]", true),
            ("[2001:db8::1]", "[2001:db8::1]", true),
            ("[2001:db8::1]", "[2001:db8::2]", false),
            ("0.0.0.0", "[2001:db8::1]", false),
            ("192.0.2.1", "[::ffff:192.0.2.1]", true),
            ("192.0.2.2", "[::ffff:192.0.2.1]", false),
            ("0.0.0.0", "[::ffff:192.0.2.1]", true),
            ("[::]", "[::ffff:192.0.2.1]", true),
            ("[::];v6only", "[::ffff:192.0.2.1]", false),
            ("[2001:db8::1]", "[::ffff:192.0.2.1]", false),
            ("[::ffff:0.0.0.0]", "192.0.2.1", true),
            ("[::ffff:0.0.0.0]", "[::]", true),
            ("[::ffff:0.0.0.0]", "[::];v6only", false),
            ("[::ffff:0.0.0.0]", "[2001:db8::1]", false),
        ];
        for (one, another, overlaps) in cases {
            assert_eq!(
                overlap(&at(one), &at(another)),
                overlaps,
                "{one} and {another}"
            );
        }
    }

    /// Verifies: REQ-RESOURCE-21. Technique: decision table over what
    /// besides the address tells two internet sockets apart -- the network
    /// namespace, the transport, the port, the device, and how each shares
    /// its port -- one part varied at a time from two sockets that overlap.
    /// Oracle: specification (Linux's `inet_bind_conflict` and
    /// `udp_lib_lport_inuse`: a device of each that is not one parts them,
    /// none on either does not; `SO_REUSEADDR` on both of two UDP sockets
    /// shares, `SO_REUSEPORT` on both shares where one user owns both);
    /// `tests/overlap.rs` holds the same to the kernel itself.
    #[test]
    fn two_sockets_of_one_address_overlap_unless_their_namespace_port_device_or_sharing_parts_them()
    {
        let cases = [
            ("inet:host:udp/53:[::]", "inet:host:udp/53:[::]", true),
            ("inet:host:udp/53:[::]", "inet:netns=a:udp/53:[::]", false),
            ("inet:netns=a:udp/53:[::]", "inet:netns=a:udp/53:[::]", true),
            ("inet:host:udp/53:[::]", "inet:host:tcp/53:[::]", false),
            ("inet:host:udp/53:[::]", "inet:host:udp/54:[::]", false),
            (
                "inet:host:udp/53:[::]",
                "inet:host:udp/53:[::];device=lo",
                true,
            ),
            (
                "inet:host:udp/53:[::];device=lo",
                "inet:host:udp/53:[::];device=lo",
                true,
            ),
            (
                "inet:host:udp/53:[::];device=lo",
                "inet:host:udp/53:[::];device=eth0",
                false,
            ),
            (
                "inet:host:udp/53:[::];reuseaddr",
                "inet:host:udp/53:[::];reuseaddr",
                false,
            ),
            (
                "inet:host:udp/53:[::];reuseaddr",
                "inet:host:udp/53:[::]",
                true,
            ),
            (
                "inet:host:udp/53:[::];reuseaddr;reuseport=1",
                "inet:host:udp/53:[::];reuseaddr;reuseport=2",
                false,
            ),
            (
                "inet:host:udp/53:[::];reuseaddr",
                "inet:host:udp/53:[::];reuseport=1",
                true,
            ),
            (
                "inet:host:udp/53:[::];reuseaddr;reuseport=1",
                "inet:host:udp/53:[::];reuseport=1",
                false,
            ),
            (
                "inet:host:tcp/53:[::];reuseport=1",
                "inet:host:tcp/53:[::];reuseport=1",
                false,
            ),
            (
                "inet:host:tcp/53:[::];reuseport=1",
                "inet:host:tcp/53:[::];reuseport=2",
                true,
            ),
            (
                "inet:host:tcp/53:[::];reuseport=1",
                "inet:host:tcp/53:[::]",
                true,
            ),
            (
                "inet:host:tcp/53:0.0.0.0;reuseport=0",
                "inet:host:tcp/53:[::];reuseport=0",
                false,
            ),
        ];
        for (one, another, overlaps) in cases {
            assert_eq!(overlap(one, another), overlaps, "{one} and {another}");
        }
    }

    /// Verifies: REQ-RESOURCE-21. Technique: partition over the classes of
    /// sockets, each against itself and every other. Oracle: specification
    /// (unix(7): a path bound already is `EADDRINUSE`, whatever the type;
    /// an abstract name is one in its network namespace, and Linux's
    /// `unix_abstract_hash` keeps the names of each type apart; sockets of
    /// two families never share a table of names).
    #[test]
    fn a_unix_or_an_abstract_socket_overlaps_one_of_its_name_and_type_alone() {
        let cases = [
            ("unix:/run/a", "unix:/run/a", true),
            ("unix:/lib/a", "unix:/usr/lib/a", true),
            ("unix:/run/a", "unix:/run/b", false),
            ("abstract:host:stream:a", "abstract:host:stream:a", true),
            ("abstract:host:stream:a", "abstract:host:stream:b", false),
            ("abstract:host:stream:a", "abstract:host:dgram:a", false),
            ("abstract:host:dgram:a", "abstract:host:seqpacket:a", false),
            (
                "abstract:host:seqpacket:a",
                "abstract:host:seqpacket:a",
                true,
            ),
            ("abstract:host:stream:a", "abstract:netns=n:stream:a", false),
            (
                "abstract:netns=n:stream:a",
                "abstract:netns=n:stream:a",
                true,
            ),
            ("unix:/a", "abstract:host:stream:/a", false),
            ("unix:/a", "inet:host:tcp/1:[::]", false),
            ("abstract:host:stream:a", "inet:host:tcp/1:[::]", false),
        ];
        for (one, another, overlaps) in cases {
            assert_eq!(overlap(one, another), overlaps, "{one} and {another}");
        }
    }

    /// Verifies: REQ-RESOURCE-21. Technique: exhaustive over the ports of a
    /// boundary set, both transports. Oracle: specification (the premise of
    /// `atomos-config`'s port rules: a program that answers on a port binds
    /// it on every address of both families, so two of them overlap exactly
    /// where their transports and numbers are one).
    #[test]
    fn two_sockets_opened_on_every_address_overlap_exactly_on_one_port() {
        let ports: Vec<Port> = Transport::EVERY
            .into_iter()
            .flat_map(|transport| [1, 22, 53, 65535].map(|number| port(transport, number)))
            .collect();
        for one in &ports {
            for another in &ports {
                assert_eq!(
                    SocketKey::opened(*one).overlaps(&SocketKey::opened(*another)),
                    one == another,
                    "{one} and {another}"
                );
            }
        }
    }

    /// Any key a module's table can write: every class, both namespaces,
    /// the addresses whose kinds the overlap rule tells apart, two devices,
    /// and every sharing.
    fn any_key() -> impl Strategy<Value = SocketKey> {
        let namespace = prop_oneof![
            Just(NetworkNamespace::Host),
            Just(NetworkNamespace::Named(name("n")))
        ];
        let addresses = [
            "0.0.0.0",
            "192.0.2.1",
            "[::]",
            "[::];v6only",
            "[2001:db8::1]",
            "[::ffff:192.0.2.1]",
            "[::ffff:0.0.0.0]",
            "[fe80::1]",
        ];
        let inet = (
            namespace.clone(),
            prop::sample::select(vec!["tcp/53", "udp/53", "udp/54"]),
            prop::sample::select(addresses.to_vec()),
            prop::sample::select(vec!["", ";device=lo", ";device=eth0"]),
            any::<bool>(),
            prop::option::of(0_u32..2),
        )
            .prop_filter_map(
                "a key the kernel binds",
                |(namespace, port, address, device, reuse_address, reuse_port)| {
                    let shared = match reuse_port {
                        Some(user) => format!(";reuseport={user}"),
                        None => String::new(),
                    };
                    let reuse_address = if reuse_address { ";reuseaddr" } else { "" };
                    SocketKey::read(&format!(
                        "inet:{namespace}:{port}:{address}{device}{reuse_address}{shared}"
                    ))
                    .ok()
                },
            );
        let unix = prop::sample::select(vec!["/run/a", "/run/b"])
            .prop_map(|path| key(&format!("unix:{path}")));
        let abstract_ = (
            namespace,
            prop::sample::select(UnixType::EVERY.to_vec()),
            prop::sample::select(vec!["a", "b"]),
        )
            .prop_map(|(namespace, kind, name)| {
                key(&format!("abstract:{namespace}:{}:{name}", kind.word()))
            });
        prop_oneof![6 => inet, 1 => unix, 1 => abstract_]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-RESOURCE-21. Technique: property over generated
        /// pairs of keys. Oracle: invariant (whether two sockets can both
        /// be bound does not depend on which is bound first, the module's
        /// introduction; `tests/overlap.rs` binds them in both orders).
        #[test]
        fn overlap_is_the_same_whichever_socket_is_bound_first(
            one in any_key(),
            another in any_key(),
        ) {
            prop_assert_eq!(one.overlaps(&another), another.overlaps(&one));
        }
    }
}
