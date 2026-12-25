// SPDX-License-Identifier: Apache-2.0

//! What a unit reaches of the network (§12b): the network a service is
//! given, and the address families it may open a socket in.

use std::fmt::Write as _;

use atomos_scand::found::{Group, Prefix};

use super::{Kind, Service};

/// What a service may reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// Nothing. A network namespace of its own with nothing in it.
    None,
    /// Local sockets only: a network namespace of its own, and the sockets
    /// bound to paths, which are reached across it.
    Unix,
    /// The network.
    Internet,
    /// The machine's interfaces and no socket at all: the machine's own
    /// network namespace, whose interfaces a program is attached to, and
    /// no address family -- what loading a packet filter is (decision
    /// 0086). A link that attaches it is made by the `bpf` call; netlink's
    /// way, which outlives the process, is closed.
    Interfaces,
    /// The kernel's own view of the network, and nothing of the network
    /// itself: the machine's network namespace, and netlink alone -- what
    /// changing the firewall's sets is, with no socket a packet leaves by.
    Kernel,
    /// The machine's interfaces down to their frames, over IPv4: the
    /// machine's network namespace, local sockets, IPv4's, and packet
    /// sockets -- what a DHCP server is, which answers a client that has no
    /// address yet on the interface it asked on. No IPv6.
    Link,
    /// The network over IPv4 alone: the machine's network namespace, local
    /// sockets and IPv4's -- what a service of the networks atomos serves
    /// reaches, which are IPv4 alone (Q-570), and what a resolver is, which
    /// asks and answers over IPv4. No IPv6, and no packet socket.
    Ipv4,
    /// The local networks alone, over IPv4 and IPv6: the machine's network
    /// namespace, local sockets and IP's, every address held by the kernel
    /// to `networks` and `groups` (`IPAddressDeny=any`, `IPAddressAllow=`
    /// both, systemd.resource-control(5)) -- what a client of the devices
    /// on the machine's own networks is, which a browse by multicast finds:
    /// the scan service (decision 0224). Never the internet, and never
    /// this machine's own loopback.
    Local {
        /// The local networks it may reach, each a prefix, which the type
        /// holds to one systemd reads as it is written: `192.168.0.0/16`.
        networks: &'static [Prefix],
        /// The multicast groups it sends to: those a browse asks at,
        /// `224.0.0.251`.
        groups: &'static [Group],
    },
    /// The kernel's announcements and local sockets, nothing of the network
    /// itself: a network namespace of its own, netlink -- the kernel's
    /// announcements of a device that comes or goes
    /// (`NETLINK_KOBJECT_UEVENT`), which reach every network namespace the
    /// initial user namespace owns since Linux 4.18 -- and local sockets.
    /// What the USB admission service reaches ([`super::Root::Peripherals`]).
    KernelAndUnix,
}

impl Network {
    /// Whether it reaches anything over IP.
    pub(super) fn reaches_ip(self) -> bool {
        matches!(
            self,
            Self::Internet | Self::Link | Self::Ipv4 | Self::Local { .. }
        )
    }

    /// The address families a service may open a socket in.
    pub(super) fn families(self) -> &'static str {
        match self {
            // Nothing at all, said as `none` rather than left out: an absent
            // directive allows every family, and so would an empty one.
            Self::None | Self::Interfaces => "none",
            Self::Unix => "AF_UNIX",
            Self::Internet | Self::Local { .. } => "AF_UNIX AF_INET AF_INET6",
            Self::Kernel => "AF_NETLINK",
            Self::Link => "AF_UNIX AF_INET AF_PACKET",
            Self::Ipv4 => "AF_UNIX AF_INET",
            Self::KernelAndUnix => "AF_UNIX AF_NETLINK",
        }
    }
}

/// The address families a service may open a socket in: what its network
/// says; for a session on the screen what a compositor needs whatever it
/// reaches -- a local socket its clients connect to, and netlink, over which
/// udev says that a screen or a keyboard came or went; netlink for a
/// service that asks the kernel over it; and a local socket for one that
/// holds until nothing needs it ([`Kind::Holding`]), which tells systemd
/// itself that it is ready (`sd_notify`) from the machine's own network
/// namespace -- the drawing unit, whose wait for a card hears udev there:
/// [`Network::Unix`] would give it a namespace of its own, cut off from
/// udev's uevents, and no netlink. Any other service that tells systemd
/// says what it reaches by its network, the socket among it.
pub(super) fn families(service: &Service) -> String {
    let network = service.network.families();
    let mut needed = Vec::new();
    if service.session.is_some() {
        needed.extend(["AF_UNIX", "AF_NETLINK"]);
    }
    if service.netlink {
        needed.push("AF_NETLINK");
    }
    // One that holds tells systemd it is ready over a local socket.
    if service.kind == Kind::Holding {
        needed.push("AF_UNIX");
    }
    if needed.is_empty() {
        return network.to_owned();
    }
    let mut families: Vec<&str> = network.split(' ').filter(|f| *f != "none").collect();
    for family in needed {
        if !families.contains(&family) {
            families.push(family);
        }
    }
    families.join(" ")
}

/// What `service` may reach, as its unit says it: its network namespace,
/// the addresses it may reach over IP, and the families it may open a
/// socket in.
pub(super) fn reach(out: &mut String, service: &Service) {
    // A network namespace of its own for one that reaches no network, and
    // for one that reaches local sockets alone: a socket bound to a path is
    // reached across it, as a database's is. And for one that hears the
    // kernel's announcements beside them: the kernel sends them into every
    // network namespace the initial user namespace owns (since Linux 4.18),
    // a system unit's own among them, while its routes, its sockets and its
    // abstract sockets stay out of netlink's and `AF_UNIX`'s reach.
    if matches!(
        service.network,
        Network::None | Network::Unix | Network::KernelAndUnix
    ) {
        let _ = writeln!(out, "PrivateNetwork=yes");
    }
    // And no address at all, for one that opens no socket of IP's: said
    // where systemd scores it, and held by the kernel for every socket the
    // service opens itself. Not for one socket activation hands it, which
    // the socket unit's own list governs (systemd.resource-control(5)).
    // For one held to the local networks, every address but theirs and its
    // groups': the kernel compares a packet it sends with its destination,
    // one it is sent with its source, so an answer to a browse by multicast
    // comes back from a device's own address on those networks.
    if let Network::Local { networks, groups } = service.network {
        let _ = writeln!(out, "IPAddressDeny=any");
        let allowed: Vec<String> = networks
            .iter()
            .map(ToString::to_string)
            .chain(groups.iter().map(ToString::to_string))
            .collect();
        let _ = writeln!(out, "IPAddressAllow={}", allowed.join(" "));
    } else if !service.network.reaches_ip() {
        let _ = writeln!(out, "IPAddressDeny=any");
    }
    let _ = writeln!(out, "RestrictAddressFamilies={}", families(service));
}
