// SPDX-License-Identifier: Apache-2.0

//! Where the public address comes from: the public network's interface, as
//! the kernel announces each change of it -- or, behind somebody else's NAT,
//! an HTTPS service that answers with the address alone.
//!
//! The interface is asked over a route netlink socket (rtnetlink(7)): a dump
//! of its IPv4 addresses, and the kernel's announcements of every address
//! added or taken away, which is how a PPPoE session's new address is noticed
//! the moment it is there rather than at the next poll. The dump is framed
//! and read by atomos-netlink, the one reading of netlink (decision 0312):
//! an answer of the dump's own sequence, read whole or refused, and asked
//! again where the kernel changed its addresses while it was read.
//!
//! [`read`] is pure, and fuzzed (§7).

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::OwnedFd;
use std::time::Duration;

use atomos_cryptography::tls::{Socket, Uninterrupted};
use atomos_netlink::{Answer, Heard, Requests};
use atomos_syscall::net::netlink::SocketAddrNetlink;
use atomos_syscall::net::{RecvFlags, Waiting};
use netlink_packet_core::NLM_F_DUMP;
use netlink_packet_route::address::AddressMessage;
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

/// Why the address could not be had from where it is asked.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It could not be asked.
    #[error("asking {url}: {why}")]
    Unasked {
        /// Where.
        url: String,
        /// What the client said.
        why: ureq::Error,
    },
    /// The answer could not be read.
    #[error("reading what {url} answered: {why}")]
    Unread {
        /// Where.
        url: String,
        /// What the client said.
        why: ureq::Error,
    },
    /// The answer is no address.
    #[error("{url} answered {body:?}, which is no IPv4 address")]
    NotAddress {
        /// Where.
        url: String,
        /// What it answered, trimmed.
        body: String,
    },
}

/// `RTMGRP_IPV4_IFADDR`: the announcements of IPv4 addresses.
const IPV4_ADDRESSES: u32 = 0x10;

/// The most one datagram of the dump holds: the kernel fills a dump's
/// datagram to 32 KiB at most (`netlink_dump`, `SKB_WITH_OVERHEAD(32768)`),
/// which this room holds whole.
const DATAGRAM: usize = 32 * 1024;

/// A route netlink socket, which the standard library has no type for:
/// its timeouts set through atomos-syscall, for [`Uninterrupted`] to read it within
/// a bound that no signal ends sooner -- the unit frozen and thawed
/// (CONTRIBUTING.md §5d rule 38).
#[derive(Debug)]
struct Netlink(OwnedFd);

impl Socket for Netlink {
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-syscall's netlink socket, which the standard library has no type for: its Socket is the one place its timeouts are set, for Uninterrupted to read it through (CONTRIBUTING.md §5d rule 38)"
    )]
    fn set_read_timeout(&self, within: Option<Duration>) -> Result<(), std::io::Error> {
        Ok(atomos_syscall::net::sockopt::set_socket_timeout(
            &self.0,
            atomos_syscall::net::sockopt::Timeout::Recv,
            within,
        )?)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-syscall's netlink socket, which the standard library has no type for: its Socket is the one place its timeouts are set, for Uninterrupted to read it through (CONTRIBUTING.md §5d rule 38)"
    )]
    fn set_write_timeout(&self, within: Option<Duration>) -> Result<(), std::io::Error> {
        Ok(atomos_syscall::net::sockopt::set_socket_timeout(
            &self.0,
            atomos_syscall::net::sockopt::Timeout::Send,
            within,
        )?)
    }
}

/// The kernel's announcements of IPv4 addresses, as they come.
#[derive(Debug)]
pub struct Watch {
    socket: Netlink,
}

impl Watch {
    /// Listening, before the first address is asked for: what changes between
    /// the two is announced rather than missed.
    ///
    /// # Errors
    ///
    /// What the kernel said.
    pub fn new() -> Result<Self, std::io::Error> {
        let socket = atomos_syscall::net::netlink::socket(
            atomos_syscall::net::netlink::ROUTE,
            Waiting::Blocks,
        )?;
        atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, IPV4_ADDRESSES))?;
        Ok(Self {
            socket: Netlink(socket),
        })
    }

    /// Wait until an address is added or taken away anywhere, or `patience`
    /// has passed: whichever it was, what to do next is to ask again. Every
    /// announcement already there is read with the first, so that a burst of
    /// them is asked about once.
    ///
    /// # Errors
    ///
    /// What the kernel said, but that nothing came, or that announcements
    /// were lost (`ENOBUFS`) -- which says that something changed, and is
    /// answered as any announcement is: by asking again.
    pub fn wait(&self, patience: Duration) -> Result<(), std::io::Error> {
        let mut buffer = vec![0u8; 16 * 1024];
        // A signal -- the unit frozen and thawed -- is no announcement: the
        // rest of the patience is waited, as the asked source's sleep waits
        // it (2026-12-14; before, it ended the wait, which cost one more
        // look at the interface and nothing else). Announcements made
        // meanwhile wait in the socket, and end it at once.
        let heard = Uninterrupted::new(&self.socket, patience).received(|socket| {
            Ok(atomos_syscall::net::recv(&socket.0, &mut buffer, RecvFlags::empty())?.0)
        });
        match heard {
            Err(error) if !waited_out(&error) => return Err(error),
            _ => {}
        }
        drained(|| {
            atomos_syscall::net::recv(&self.socket.0, &mut buffer, RecvFlags::DONTWAIT)
                .map(|(read, _)| read)
        })
    }
}

/// The announcements after the first, each `read` until none is left: a
/// read that found some lost (`ENOBUFS`) or that a signal ended read past,
/// as either says only that something changed. Bounded: announcements that
/// never stop coming are asked about now and again after the next, rather
/// than read for ever.
fn drained(
    mut read: impl FnMut() -> Result<usize, atomos_syscall_process::Errno>,
) -> Result<(), std::io::Error> {
    use atomos_syscall_process::Errno;
    for _ in 0..64 {
        match read() {
            Ok(_) | Err(Errno::NOBUFS | Errno::INTR) => {}
            Err(Errno::AGAIN) => return Ok(()),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// Whether a wait for an announcement ended as one does: nothing came
/// within the patience, or announcements were lost (`ENOBUFS`), which says
/// something changed.
fn waited_out(error: &std::io::Error) -> bool {
    error.kind() == ErrorKind::TimedOut
        || error.raw_os_error() == Some(atomos_syscall_process::Errno::NOBUFS.raw_os_error())
}

/// The interface's index, as the kernel answered the question for it:
/// none where the network has no interface by the name (`ENODEV`).
fn indexed(
    answer: Result<u32, atomos_syscall_process::Errno>,
) -> Result<Option<u32>, std::io::Error> {
    match answer {
        Ok(index) => Ok(Some(index)),
        Err(atomos_syscall_process::Errno::NODEV) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// The IPv4 addresses the interface `name` has now: none where it is not
/// there, or has no address yet.
///
/// # Errors
///
/// What the kernel said.
pub fn of_interface(name: &str) -> Result<Vec<Ipv4Addr>, std::io::Error> {
    let socket =
        atomos_syscall::net::netlink::socket(atomos_syscall::net::netlink::ROUTE, Waiting::Blocks)?;
    // Its index asked of the kernel each time, over the socket at hand
    // (netdevice(7): any socket answers), in the network the program is in:
    // a PPPoE session's interface is made anew, under the same name, with
    // each session -- and `/sys` says what the network it was mounted in
    // has, which need not be this one.
    let Some(index) = indexed(atomos_syscall::net::netdevice::name_to_index(&socket, name))? else {
        return Ok(Vec::new());
    };
    atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0))?;
    let mut socket = Uninterrupted::new(Netlink(socket), Duration::from_secs(5));
    let mut requests = Requests::default();
    let mut buffer = vec![0u8; DATAGRAM];
    atomos_netlink::redumped(|| {
        let mut asked = AddressMessage::default();
        asked.header.family = AddressFamily::Inet;
        let request = requests.framed(RouteNetlinkMessage::GetAddress(asked), NLM_F_DUMP);
        atomos_syscall::net::sendto(
            &socket.get_ref().0,
            request.bytes(),
            &SocketAddrNetlink::new(0, 0),
        )?;
        let mut answer = request.answer();
        let mut found = Vec::new();
        loop {
            let received = socket.received(|socket| {
                Ok(atomos_syscall::net::recv(&socket.0, &mut buffer, RecvFlags::empty())?.0)
            })?;
            if read(&mut answer, &buffer[..received], index, &mut found)
                .map_err(std::io::Error::other)?
            {
                return Ok((found, answer));
            }
        }
    })
}

/// The IPv4 addresses of the interface of `index` that one datagram of the
/// dump's `answer` holds, added to `found` -- of each, this end's: the
/// local one where the link has another end beside it, as on a
/// point-to-point link; whether the dump is done.
///
/// # Errors
///
/// What the kernel answered instead of its addresses
/// ([`atomos_netlink::Error`]).
pub fn read(
    answer: &mut Answer,
    datagram: &[u8],
    index: u32,
    found: &mut Vec<Ipv4Addr>,
) -> Result<bool, atomos_netlink::Error> {
    let heard = answer.read(datagram, |message| {
        if let RouteNetlinkMessage::NewAddress(message) = message
            && let Some(address) = atomos_netlink::route::address(&message)
            && let IpAddr::V4(local) = address.local.address()
            && address.link == index
        {
            found.push(local);
        }
    })?;
    Ok(heard != Heard::Continues)
}

/// Whether nobody outside can reach `address`: one of the private ranges
/// (RFC 1918), the carrier's NAT (RFC 6598), link-local, the loopback, or
/// "this network".
#[must_use]
pub fn private(address: Ipv4Addr) -> bool {
    let [first, second, ..] = address.octets();
    address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || first == 0
        || (first == 100 && (64..128).contains(&second))
}

/// What `url` says the address is: the body, the address alone.
///
/// # Errors
///
/// [`Error`]: what went wrong asking, or a body that is no address.
pub fn asked(agent: &ureq::Agent, url: &str) -> Result<Ipv4Addr, Error> {
    let mut answer = agent
        .get(url)
        .header("User-Agent", crate::USER_AGENT)
        .call()
        .map_err(|why| Error::Unasked {
            url: url.to_owned(),
            why,
        })?;
    let body = answer
        .body_mut()
        .with_config()
        .limit(1024)
        .read_to_string()
        .map_err(|why| Error::Unread {
            url: url.to_owned(),
            why,
        })?;
    body.trim().parse().map_err(|_| Error::NotAddress {
        url: url.to_owned(),
        body: body.trim().to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::net::{IpAddr, Ipv6Addr};

    use atomos_cryptography::tls::Socket as _;
    use atomos_netlink::{Answer, Requests};
    use atomos_syscall::net::Waiting;
    use atomos_syscall::net::sockopt::{self, Timeout as Direction};
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;
    use netlink_packet_core::{
        DoneMessage, NLM_F_DUMP, NetlinkHeader, NetlinkMessage, NetlinkPayload,
    };
    use netlink_packet_route::address::{AddressAttribute, AddressMessage};
    use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

    use super::{Ipv4Addr, Netlink, drained, indexed, private, read, waited_out};

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the test reads back the timeouts the netlink socket's Socket sets, which Uninterrupted reads it through (CONTRIBUTING.md §5d rule 38)"
    )]
    fn a_netlink_socket_is_given_its_timeouts_through_atomos_syscall() {
        let socket = Netlink(
            atomos_syscall::net::netlink::socket(
                atomos_syscall::net::netlink::ROUTE,
                Waiting::Blocks,
            )
            .expect("a socket"),
        );
        let within = Timeout::Answer.duration();
        socket.set_read_timeout(Some(within)).expect("set");
        socket.set_write_timeout(Some(within)).expect("set");
        assert_eq!(
            sockopt::socket_timeout(&socket.0, Direction::Recv).expect("read back"),
            Some(within)
        );
        assert_eq!(
            sockopt::socket_timeout(&socket.0, Direction::Send).expect("read back"),
            Some(within)
        );
        socket.set_read_timeout(None).expect("unset");
        assert_eq!(
            sockopt::socket_timeout(&socket.0, Direction::Recv).expect("read back"),
            None
        );
    }

    #[test]
    fn a_wait_ends_as_one_does_where_nothing_came_or_announcements_were_lost() {
        assert!(waited_out(&std::io::Error::from(ErrorKind::TimedOut)));
        assert!(waited_out(&std::io::Error::from_raw_os_error(
            atomos_syscall_process::Errno::NOBUFS.raw_os_error()
        )));
        assert!(!waited_out(&std::io::Error::from(
            ErrorKind::ConnectionReset
        )));
    }

    /// The answer to a dump of addresses, and the bytes of one datagram
    /// of it, as the kernel writes it: an `RTM_NEWADDR` for interface 3 on
    /// a point-to-point link -- the other end's address, then this end's
    /// --, one for interface 2, one of IPv6 for interface 3, and the end of
    /// the dump.
    fn dumped() -> (Answer, Vec<u8>) {
        let mut requests = Requests::default();
        let request = requests.framed(
            RouteNetlinkMessage::GetAddress(AddressMessage::default()),
            NLM_F_DUMP,
        );
        let mut datagram = Vec::new();
        let mut add = |payload: NetlinkPayload<RouteNetlinkMessage>| {
            let mut header = NetlinkHeader::default();
            header.sequence_number = request.sequence();
            let mut message = NetlinkMessage::new(header, payload);
            message.finalize();
            let mut bytes = vec![0; message.buffer_len()];
            message.serialize(&mut bytes);
            datagram.extend(bytes);
        };
        for (family, index, attributes) in [
            (
                AddressFamily::Inet,
                3,
                vec![
                    AddressAttribute::Address(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
                    AddressAttribute::Local(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))),
                ],
            ),
            (
                AddressFamily::Inet,
                2,
                vec![AddressAttribute::Local(IpAddr::V4(Ipv4Addr::new(
                    192, 168, 1, 5,
                )))],
            ),
            (
                AddressFamily::Inet6,
                3,
                vec![AddressAttribute::Address(IpAddr::V6(Ipv6Addr::LOCALHOST))],
            ),
        ] {
            let mut message = AddressMessage::default();
            message.header.family = family;
            message.header.index = index;
            message.header.prefix_len = 32;
            message.attributes = attributes;
            add(NetlinkPayload::InnerMessage(
                RouteNetlinkMessage::NewAddress(message),
            ));
        }
        add(NetlinkPayload::Done(DoneMessage::default()));
        (request.answer(), datagram)
    }

    /// Verifies: REQ-NETLINK-6. Technique: partition. Oracle: specification.
    #[test]
    fn an_interface_s_address_is_its_own_end_of_the_link() {
        let (mut answer, datagram) = dumped();
        let mut found = Vec::new();
        assert!(read(&mut answer, &datagram, 3, &mut found).expect("read"));
        assert_eq!(found, [Ipv4Addr::new(203, 0, 113, 7)]);
        let (mut answer, datagram) = dumped();
        let mut other = Vec::new();
        assert!(read(&mut answer, &datagram, 2, &mut other).expect("read"));
        assert_eq!(other, [Ipv4Addr::new(192, 168, 1, 5)]);
    }

    /// Verifies: REQ-NETLINK-3, REQ-NETLINK-4. Technique: partition. Oracle: specification.
    #[test]
    fn a_dump_goes_on_until_its_end_and_one_cut_short_is_refused() {
        let (mut answer, datagram) = dumped();
        let mut found = Vec::new();
        // The datagram without its end: the dump goes on.
        let end = datagram.len() - 20;
        assert!(!read(&mut answer, &datagram[..end], 3, &mut found).expect("read"));
        assert_eq!(found, [Ipv4Addr::new(203, 0, 113, 7)]);
        let (mut answer, datagram) = dumped();
        assert!(matches!(
            read(&mut answer, &datagram[..30], 3, &mut Vec::new()),
            Err(atomos_netlink::Error::Undecodable)
        ));
    }

    /// Verifies: REQ-NETLINK-3, REQ-NETLINK-5, REQ-NETLINK-6. Technique: partition. Oracle: specification.
    /// The fuzz target's seeds read as the kernel's answers they stand
    /// for, so that its runs start from what the kernel says.
    #[test]
    fn the_fuzzers_seeds_are_read() {
        let seed = |name: &str| {
            let datagram = std::fs::read(format!(
                "{}/../../fuzz/corpus/read_interface_addresses/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("a seed");
            // The seeds answer request 1, the first a socket makes, of the
            // addresses of interface 3.
            let mut answer = Requests::default()
                .framed(
                    RouteNetlinkMessage::GetAddress(AddressMessage::default()),
                    NLM_F_DUMP,
                )
                .answer();
            let mut found = Vec::new();
            let outcome = read(&mut answer, &datagram, 3, &mut found);
            (outcome, found, answer.interrupted())
        };
        let (outcome, found, interrupted) = seed("addresses.bin");
        assert!(outcome.expect("read"), "the dump's end");
        assert_eq!(found, [Ipv4Addr::new(203, 0, 113, 7)]);
        assert!(!interrupted);
        let (outcome, found, interrupted) = seed("interrupted.bin");
        assert!(outcome.expect("read"));
        assert_eq!(found, [Ipv4Addr::new(203, 0, 113, 7)]);
        assert!(interrupted, "NLM_F_DUMP_INTR");
        let (outcome, _, _) = seed("refused.bin");
        assert_eq!(outcome.expect_err("refused").errno(), Some(1));
    }

    /// Verifies: REQ-NETLINK-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_dump_the_kernel_ended_with_an_errno_is_refused_not_read_as_no_address() {
        // The datagram with its end replaced by one carrying ENOMEM, as a
        // dump callback that failed says it: the addresses before it are
        // no list of the interface's.
        let (mut answer, datagram) = dumped();
        let mut ended = datagram[..datagram.len() - 20].to_vec();
        let mut header = NetlinkHeader::default();
        header.sequence_number = 1;
        let mut done = DoneMessage::default();
        done.code = -12;
        let mut message =
            NetlinkMessage::<RouteNetlinkMessage>::new(header, NetlinkPayload::Done(done));
        message.finalize();
        let mut bytes = vec![0; message.buffer_len()];
        message.serialize(&mut bytes);
        ended.extend(bytes);
        let refused = read(&mut answer, &ended, 3, &mut Vec::new()).expect_err("refused");
        assert_eq!(refused.errno(), Some(12));
    }

    #[test]
    fn what_nobody_outside_can_reach_is_private() {
        for address in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.1.1",
            "127.0.0.1",
            "0.0.0.0",
        ] {
            assert!(private(address.parse().expect("an address")), "{address}");
        }
        for address in ["203.0.113.7", "100.128.0.1", "172.32.0.1", "8.8.8.8"] {
            assert!(!private(address.parse().expect("an address")), "{address}");
        }
    }

    /// The interface asked for by its name: its index where the network has
    /// it, none where it has no interface by the name, and what else the
    /// kernel says said (equivalence classes of SIOCGIFINDEX's answer,
    /// netdevice(7)).
    #[test]
    fn an_interface_is_its_index_none_where_absent_and_else_what_the_kernel_said() {
        assert_eq!(indexed(Ok(3)).expect("an index"), Some(3));
        assert_eq!(indexed(Err(Errno::NODEV)).expect("none"), None);
        let error = indexed(Err(Errno::PERM)).expect_err("refused");
        assert_eq!(error.raw_os_error(), Some(Errno::PERM.raw_os_error()));
    }

    /// The announcements after the first read until none is left: lost ones
    /// and a read a signal ended read past, the end of them an end, and a
    /// failure said; and at most 64, so that announcements that never stop
    /// are asked about after each 64 (boundary value: the 64th read; the
    /// oracle is the reads made).
    #[test]
    fn announcements_are_read_until_none_is_left_and_64_at_most() {
        let mut answers = [
            Ok(40),
            Err(Errno::NOBUFS),
            Err(Errno::INTR),
            Err(Errno::AGAIN),
        ]
        .into_iter();
        drained(|| answers.next().expect("read no more often than answered")).expect("drained");
        assert!(answers.next().is_none(), "every answer read");
        let failed = drained(|| Err(Errno::PERM)).expect_err("failed");
        assert_eq!(failed.raw_os_error(), Some(Errno::PERM.raw_os_error()));
        let mut reads = 0;
        drained(|| {
            reads += 1;
            Ok(40)
        })
        .expect("bounded");
        assert_eq!(reads, 64);
    }
}
