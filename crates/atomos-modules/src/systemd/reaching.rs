// SPDX-License-Identifier: Apache-2.0

//! What a unit reaches of the network and of other programs' sockets
//! (§12b): the network a service is given, the address families it may
//! open a socket in, and the one socket of a system daemon a unit of
//! root's may reach, written into the unit with the namespace and the
//! `/run` that hold it to them.

use std::fmt::Write as _;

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
}

impl Network {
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
        }
    }
}

/// The one socket of a system daemon a unit of root's may reach (§12b): a
/// daemon whose interface does what the unit is for for root alone, so that
/// no account of its own could ask it. A closed list, each named and argued
/// here, as [`Root`](super::Root)'s cases are.
///
/// Root reaching a socket is the danger §12b names -- systemd and D-Bus
/// take any process of root's for an administrator -- so the unit's `/run`
/// is a directory of its own holding that one socket and the unit's own
/// directories, and nothing else: neither `/run/systemd/private` nor the
/// bus is there to reach, and a network namespace of its own holds no
/// abstract socket of anybody's. The rest of the baseline stays whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonSocket {
    /// journald's varlink socket (`io.systemd.Journal`): systemd 257's
    /// journald answers its methods -- `Rotate` and `FlushToVar` among
    /// them -- to root alone (`SD_VARLINK_SERVER_ROOT_ONLY`).
    Journal,
}

impl DaemonSocket {
    /// Where the socket is.
    #[must_use]
    pub fn path(self) -> &'static str {
        match self {
            Self::Journal => "/run/systemd/journal/io.systemd.journal",
        }
    }

    /// Why, in the unit, for whoever reads it there.
    fn because(self) -> &'static str {
        match self {
            Self::Journal => {
                "journald's varlink socket, whose methods journald answers to root alone; its \
                 /run holds that socket and its own directories, nothing else"
            }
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

/// What `service` reaches of the network and of other programs' sockets.
pub(super) fn what_it_reaches(out: &mut String, service: &Service) {
    // A network namespace of its own for one that reaches no network, and
    // for one that reaches local sockets alone: a socket bound to a path is
    // reached across it, as a database's is.
    if matches!(service.network, Network::None | Network::Unix) {
        let _ = writeln!(out, "PrivateNetwork=yes");
    }
    let _ = writeln!(out, "RestrictAddressFamilies={}", families(service));
    // Root's one socket of a daemon's, and nothing else of `/run` but its
    // own directories, which systemd binds in after it (§12b).
    if let Some(socket) = service.daemon_socket {
        let _ = writeln!(
            out,
            "# Reaches {} alone: {}.",
            socket.path(),
            socket.because()
        );
        let _ = writeln!(out, "TemporaryFileSystem=/run");
        let _ = writeln!(out, "BindReadOnlyPaths={}", socket.path());
    }
}
