// SPDX-License-Identifier: Apache-2.0

//! The output chain's walls about a port of the loopback that one account
//! alone may reach and one alone may answer from: Unbound's port of the
//! resolver's front (`crate::unbound::FRONT_ONLY`).

use atomos_ruleset::rules::make::{self, ACCEPT, DROP};
use atomos_ruleset::rules::{Field, Interval, Rule, Term, Verdict};

use super::{LOOPBACK, ORIGINAL, flags};

/// The output chain's rules that let one account's datagrams and
/// connections alone reach a port of the loopback, where `reserved` names
/// one: the resolver's port of its front (`crate::unbound::FRONT_ONLY`),
/// whose header Unbound believes of whoever connects or sends a datagram.
/// The account by its name, which nftables reads as a uid from the image's
/// account database as the ruleset loads, as the scan service's is.
/// Every other account's connection is reset at once, root's among them,
/// at its first packet, the SYN without an ACK: what the machine sends on a
/// connection it did not open there -- sshd's answer to an administrator
/// whose own port has the same number, tracked or the SYN proxy's untracked
/// one, which the proof follows out by the loopback (decision 0309, its
/// administrators' way in) -- is no connection to the port. Every other
/// account's datagram is dropped where it goes the way its exchange began
/// (`ct direction original`), by `!=`: an answer -- to a client of the
/// machine's own whose port has the same number -- is no datagram to the
/// port, and a datagram no socket sent -- the kernel's own, as WireGuard's
/// answer to an administrator is -- has no account, which no test of one
/// holds for; both pass as they did. Over IPv4 and IPv6 alike, as the
/// family `inet` is. And what leaves the port is its server's alone, Unbound's
/// account's, by `!=` as well: another account bound to it while Unbound is
/// down has its handshake's SYN-ACK, which the kernel gives the listening
/// socket's account, and every byte it writes dropped, so that the front
/// connects to nobody (measured on Linux 6.12, 2026-12-29); what no socket
/// of an account's sends -- the kernel's reset for the port closed, a
/// SYN-ACK of a SYN cookie -- passes as it did. Where the kernel answers
/// with SYN cookies, the other account's handshake completes, and what it
/// wrote leaves once it closes its socket, which then has no account
/// (measured the same day): the front sends no byte on a connection whose
/// other end the kernel does not say is Unbound's account's
/// (`atomos_resolver_tls::peer`), and this wall is the second layer. The wall stands in the
/// output hook, which root and an account holding `CAP_NET_RAW` can pass by
/// a packet socket -- Kea's, `_kea`, today (its unit's
/// `AmbientCapabilities=CAP_NET_RAW`) -- whose frame for `127.0.0.1` is a
/// martian while `accept_local` and `route_localnet` are 0 on every
/// interface (`dns:proxied_frames_martian/<setting>`).
///
/// The ruleset is loaded before the port is opened: what brings the
/// networks up `Requires=` and is `After=` the firewall's owner,
/// `atomos-firewall.service` (this module's drop-in), and is
/// `Before=network.target`, and Unbound, which binds its ports as it
/// starts, is `After=network.target`.
pub(super) fn reserved(reserved: Option<crate::unbound::Reserved>) -> Vec<Rule> {
    let Some(crate::unbound::Reserved {
        port,
        account,
        server,
    }) = reserved
    else {
        return Vec::new();
    };
    let out_by_the_loopback = || make::names(Field::OutputInterface, &[LOOPBACK]);
    let left = |from: Field| {
        Rule::of(vec![
            out_by_the_loopback(),
            make::port(from, port),
            make::not_names(Field::SocketUser, &[server]),
            DROP,
        ])
    };
    vec![
        left(Field::TcpSourcePort).headed(format!(
            "What leaves the loopback's port {port} is {server}'s alone: another\n\
             account bound there while its server is down answers nobody."
        )),
        left(Field::UdpSourcePort),
        Rule::of(vec![
            out_by_the_loopback(),
            make::tcp_or_udp(),
            make::port(Field::TransportDestinationPort, port),
            make::names(Field::SocketUser, &[account]),
            ACCEPT,
        ])
        .headed(format!(
            "The loopback's port {port} takes the datagrams and connections of\n\
             {account} alone: each begins with the address its server answers as."
        )),
        Rule::of(vec![
            out_by_the_loopback(),
            make::port(Field::TcpDestinationPort, port),
            make::flags(flags::SYN | flags::ACK, flags::SYN, false),
            Term::Verdict(Verdict::Reset),
        ]),
        Rule::of(vec![
            out_by_the_loopback(),
            make::port(Field::UdpDestinationPort, port),
            make::not_names(Field::SocketUser, &[account]),
            make::is(Field::ConnectionDirection, &[Interval::of(ORIGINAL)]),
            DROP,
        ]),
    ]
}
