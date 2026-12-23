// SPDX-License-Identifier: Apache-2.0

//! A socket a machine listens on, keyed as the kernel decides whether two
//! binds overlap (the draft decision on conflict detection, point 1;
//! roadmap M3.165): an internet socket by its network namespace, family,
//! protocol, address or wildcard, bound device, port and the account that
//! shares its port (`SO_REUSEPORT`), a Unix socket by its path and an
//! abstract one by its name in its network namespace. Whether two keys
//! overlap is the kernel's rule and roadmap M3.163's function; this module
//! is the key, in one spelling.
//!
//! | Socket | Text after `listen:` |
//! |---|---|
//! | internet | `inet:host:tcp/22:[::]`, `inet:netns=lan:udp/53:192.0.2.1;device=lan0;reuse=0` |
//! | Unix | `unix:/run/atomos/x.socket` |
//! | abstract | `abstract:host:/tmp/.X11-unix/X0` |
//!
//! An internet socket's options follow its address in this order, each
//! where it holds: `v6only` (an IPv6 socket that does not take IPv4's
//! traffic), `device=<name>` (`SO_BINDTODEVICE`), `reuse=<uid>`.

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
/// (`0.0.0.0`, `::`) or one address, and for IPv6 whether the socket takes
/// IPv6 alone (`IPV6_V6ONLY`) -- held only where it changes the bind, on
/// `::`, whose wildcard would otherwise take IPv4's traffic as well, and
/// on an IPv4-mapped address (`::ffff:0:0/96`), so that one bind has one
/// spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Endpoint {
    address: IpAddr,
    only: bool,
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
    /// changes the bind.
    #[must_use]
    pub fn ipv6(address: Ipv6Addr, only: bool) -> Self {
        Self {
            address: IpAddr::V6(address),
            only: only && v6only_binds(address),
        }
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
}

/// Whether `IPV6_V6ONLY` changes a bind to `address`: on the wildcard and
/// on an IPv4-mapped address alone.
fn v6only_binds(address: Ipv6Addr) -> bool {
    address.is_unspecified() || address.to_ipv4_mapped().is_some()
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

/// A socket listened on, by everything the kernel compares when it binds
/// one beside another.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SocketKey {
    /// An internet socket.
    Inet {
        /// Its network namespace.
        namespace: NetworkNamespace,
        /// Its transport and port.
        port: Port,
        /// Its family and address.
        endpoint: Endpoint,
        /// The device it is bound to, where it is (`SO_BINDTODEVICE`).
        device: Option<DeviceName>,
        /// The user identifier its port is shared with, where it shares
        /// one (`SO_REUSEPORT`: sockets of one user alone share a port).
        reuse: Option<u32>,
    },
    /// A Unix socket in the file system.
    Unix(SocketPath),
    /// An abstract Unix socket, by its name in its network namespace.
    Abstract {
        /// Its network namespace.
        namespace: NetworkNamespace,
        /// Its name.
        name: AbstractName,
    },
}

impl SocketKey {
    /// The socket a firewall's opening of `port` admits traffic to: the
    /// port on every address of the machine's own namespace, both
    /// families, no device and no shared port.
    #[must_use]
    pub fn opened(port: Port) -> Self {
        Self::Inet {
            namespace: NetworkNamespace::Host,
            port,
            endpoint: Endpoint::ipv6(Ipv6Addr::UNSPECIFIED, false),
            device: None,
            reuse: None,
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
                let (namespace, name) = rest
                    .split_once(':')
                    .ok_or_else(|| refused("it names no network namespace"))?;
                Ok(Self::Abstract {
                    namespace: namespace_of(namespace).ok_or_else(|| refused(NAMESPACE))?,
                    name: AbstractName::read(name)?,
                })
            }
            "inet" => {
                let mut fields = rest.splitn(3, ':');
                let (Some(namespace), Some(port), Some(rest)) =
                    (fields.next(), fields.next(), fields.next())
                else {
                    return Err(refused("it is not inet:<namespace>:<port>:<address>"));
                };
                let namespace = namespace_of(namespace).ok_or_else(|| refused(NAMESPACE))?;
                let port = Port::read(port)?;
                let mut options = rest.split(';');
                let address = options.next().unwrap_or_default();
                let mut options = options.peekable();
                let only = options.next_if_eq(&"v6only").is_some();
                let device = match options.next_if(|option| option.starts_with("device=")) {
                    Some(option) => Some(DeviceName::read(&option["device=".len()..])?),
                    None => None,
                };
                let reuse = match options.next_if(|option| option.starts_with("reuse=")) {
                    Some(option) => Some(
                        decimal::<u32>(&option["reuse=".len()..])
                            .ok_or_else(|| refused("its reuse names no user identifier"))?,
                    ),
                    None => None,
                };
                if options.next().is_some() {
                    return Err(refused(
                        "an option is unknown, repeated or out of the order v6only, device, reuse",
                    ));
                }
                let endpoint = match address
                    .strip_prefix('[')
                    .and_then(|inner| inner.strip_suffix(']'))
                {
                    Some(inner) => {
                        let address: Ipv6Addr = inner
                            .parse()
                            .map_err(|_| refused("its IPv6 address cannot be read"))?;
                        if only && !v6only_binds(address) {
                            return Err(refused(
                                "v6only is said only of :: and of an IPv4-mapped address",
                            ));
                        }
                        Endpoint::ipv6(address, only)
                    }
                    None if !only => Endpoint::ipv4(
                        address
                            .parse()
                            .map_err(|_| refused("its IPv4 address cannot be read"))?,
                    ),
                    None => return Err(refused("an IPv4 socket is not v6only")),
                };
                Ok(Self::Inet {
                    namespace,
                    port,
                    endpoint,
                    device,
                    reuse,
                })
            }
            _ => Err(refused("its class is none of inet, unix and abstract")),
        }
    }

    /// The address the key binds, for an internet socket.
    #[must_use]
    pub fn address(&self) -> Option<IpAddr> {
        match self {
            Self::Inet { endpoint, .. } => Some(endpoint.address()),
            Self::Unix(_) | Self::Abstract { .. } => None,
        }
    }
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
            Self::Abstract { namespace, name } => {
                write!(formatter, "abstract:{namespace}:{}", name.text())
            }
            Self::Inet {
                namespace,
                port,
                endpoint,
                device,
                reuse,
            } => {
                write!(formatter, "inet:{namespace}:{port}:")?;
                match endpoint.address() {
                    IpAddr::V4(address) => write!(formatter, "{address}")?,
                    IpAddr::V6(address) => write!(formatter, "[{address}]")?,
                }
                if endpoint.only() {
                    formatter.write_str(";v6only")?;
                }
                if let Some(device) = device {
                    write!(formatter, ";device={device}")?;
                }
                if let Some(uid) = reuse {
                    write!(formatter, ";reuse={uid}")?;
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::num::NonZeroU16;

    use super::{AbstractName, Endpoint, NetworkNamespace, Port, SocketKey, SocketPath, Transport};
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

    fn port(number: u16) -> Port {
        Port {
            transport: Transport::Udp,
            number: NonZeroU16::new(number).unwrap_or(NonZeroU16::MIN),
        }
    }

    fn name(text: &str) -> Name {
        Name::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// One key of every kind and option, with the text the module's table
    /// gives it.
    fn every() -> Vec<(SocketKey, &'static str)> {
        vec![
            (
                SocketKey::opened(Port::read("tcp/22").unwrap_or_else(|_| port(1))),
                "inet:host:tcp/22:[::]",
            ),
            (
                SocketKey::Inet {
                    namespace: NetworkNamespace::Named(name("lan")),
                    port: port(53),
                    endpoint: Endpoint::ipv4(Ipv4Addr::new(192, 0, 2, 1)),
                    device: DeviceName::read("lan0").ok(),
                    reuse: Some(0),
                },
                "inet:netns=lan:udp/53:192.0.2.1;device=lan0;reuse=0",
            ),
            (
                SocketKey::Inet {
                    namespace: NetworkNamespace::Host,
                    port: port(5353),
                    endpoint: Endpoint::ipv6(Ipv6Addr::UNSPECIFIED, true),
                    device: None,
                    reuse: Some(4_294_967_295),
                },
                "inet:host:udp/5353:[::];v6only;reuse=4294967295",
            ),
            (
                SocketKey::Inet {
                    namespace: NetworkNamespace::Host,
                    port: port(5353),
                    endpoint: Endpoint::ipv6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), false),
                    device: None,
                    reuse: None,
                },
                "inet:host:udp/5353:[2001:db8::1]",
            ),
            (
                SocketKey::Inet {
                    namespace: NetworkNamespace::Host,
                    port: port(67),
                    endpoint: Endpoint::ipv4(Ipv4Addr::UNSPECIFIED),
                    device: DeviceName::read("eth0").ok(),
                    reuse: None,
                },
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
                    name: AbstractName::read("/tmp/.X11-unix/X0")
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                },
                "abstract:host:/tmp/.X11-unix/X0",
            ),
        ]
    }

    /// Verifies: REQ-RESOURCE-1, REQ-RESOURCE-13. Technique: partition, every
    /// variant. Oracle: specification (the table) and relation (the round
    /// trip).
    #[test]
    fn every_socket_key_has_the_text_the_table_gives_and_reads_back_as_itself() {
        // Oracle: the module's table, both ways.
        for (key, text) in every() {
            assert_eq!(key.to_string(), text);
            assert_eq!(SocketKey::read(text), Ok(key), "{text}");
        }
    }

    /// Verifies: REQ-RESOURCE-1. Technique: metamorphic -- two spellings of one
    /// address. Oracle: relation.
    #[test]
    fn a_key_holds_its_address_in_its_one_spelling() {
        // Metamorphic: a second spelling of one address is one key.
        // Oracle: RFC 5952's text of an IPv6 address.
        let key = SocketKey::read("inet:host:tcp/22:[2001:0db8:0:0::1]")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(key.to_string(), "inet:host:tcp/22:[2001:db8::1]");
        assert_eq!(
            key.address(),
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

    /// Verifies: REQ-RESOURCE-1. Technique: decision table over the IPv6
    /// addresses -- the wildcard, an IPv4-mapped address, a specific one --
    /// and `IPV6_V6ONLY` set or not. Oracle: specification (ipv6(7):
    /// `IPV6_V6ONLY` decides whether `::` takes IPv4's traffic and whether
    /// an IPv4-mapped address can be bound at all; on any other address it
    /// changes nothing, so it is no part of the key there).
    #[test]
    fn v6only_is_part_of_a_key_only_where_it_changes_the_bind() {
        let mapped = Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped();
        let specific = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        for (address, kept) in [
            (Ipv6Addr::UNSPECIFIED, true),
            (mapped, true),
            (specific, false),
            (Ipv6Addr::LOCALHOST, false),
        ] {
            assert_eq!(Endpoint::ipv6(address, true).only(), kept, "{address}");
            assert!(!Endpoint::ipv6(address, false).only(), "{address}");
            assert_eq!(Endpoint::ipv6(address, true).address(), IpAddr::V6(address));
        }
        assert_eq!(
            Endpoint::ipv6(specific, true),
            Endpoint::ipv6(specific, false),
            "one bind, one key"
        );
        let refused = "v6only is said only of :: and of an IPv4-mapped address";
        for text in [
            "inet:host:tcp/22:[2001:db8::1];v6only",
            "inet:host:tcp/22:[::1];v6only",
        ] {
            assert_eq!(
                SocketKey::read(text).map_err(|error| error.why),
                Err(refused),
                "{text}"
            );
        }
        let key = SocketKey::read("inet:host:tcp/22:[::ffff:192.0.2.1];v6only")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            key.to_string(),
            "inet:host:tcp/22:[::ffff:192.0.2.1];v6only"
        );
    }

    /// Verifies: REQ-RESOURCE-2, REQ-RESOURCE-3. Technique: syntax, each
    /// part of the key mutated once. Oracle: specification.
    #[test]
    fn a_text_that_spells_no_socket_key_is_refused_saying_why() {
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
                "inet:host:tcp/22:[::];reuse=-1",
                "its reuse names no user identifier",
            ),
            (
                "inet:host:tcp/22:[::];reuse=0;v6only",
                "an option is unknown, repeated or out of the order v6only, device, reuse",
            ),
            (
                "inet:host:tcp/22:[::];zone=lan",
                "an option is unknown, repeated or out of the order v6only, device, reuse",
            ),
            (
                "inet:host:tcp/22:[::];device=a/b",
                "it is not one to 15 letters, digits and _.+@-, nor . or ..",
            ),
            ("abstract:host", "it names no network namespace"),
            (
                "abstract:x:y",
                "its network namespace is neither host nor netns=<name>",
            ),
            ("abstract:host:", "it is empty or longer than 107 bytes"),
            (
                "abstract:host:a\u{7}",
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
}
