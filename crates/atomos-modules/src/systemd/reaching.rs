// SPDX-License-Identifier: Apache-2.0

//! What a unit reaches of the network (§12b): the network a service is
//! given, and the address families it may open a socket in.

use super::Service;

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
        matches!(self, Self::Internet | Self::Link | Self::Ipv4)
    }

    /// The address families a service may open a socket in.
    pub(super) fn families(self) -> &'static str {
        match self {
            // Nothing at all, said as `none` rather than left out: an absent
            // directive allows every family, and so would an empty one.
            Self::None | Self::Interfaces => "none",
            Self::Unix => "AF_UNIX",
            Self::Internet => "AF_UNIX AF_INET AF_INET6",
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
/// udev says that a screen or a keyboard came or went; and netlink for a
/// service that asks the kernel over it.
pub(super) fn families(service: &Service) -> String {
    let network = service.network.families();
    let mut needed = Vec::new();
    if service.session.is_some() {
        needed.extend(["AF_UNIX", "AF_NETLINK"]);
    }
    if service.netlink {
        needed.push("AF_NETLINK");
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
