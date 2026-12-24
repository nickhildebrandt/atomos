// SPDX-License-Identifier: Apache-2.0

//! Where the public address comes from: the public network's interface, as
//! the kernel announces each change of it -- or, behind somebody else's NAT,
//! an HTTPS service that answers with the address alone.
//!
//! The interface is asked over a route netlink socket (rtnetlink(7)): a dump
//! of its IPv4 addresses, and the kernel's announcements of every address
//! added or taken away, which is how a PPPoE session's new address is noticed
//! the moment it is there rather than at the next poll.

use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::os::fd::OwnedFd;
use std::time::Duration;

use atomos_cryptography::tls::{Socket, Uninterrupted};
use atomos_syscall::net::netlink::SocketAddrNetlink;
use atomos_syscall::net::{RecvFlags, Waiting};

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

/// What the kernel answered instead of its list of addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unlisted {
    /// A message shorter than it says it is.
    #[error("a netlink message cut short")]
    Cut,
    /// The kernel refused the request.
    #[error("the kernel refused the request for addresses")]
    Refused,
}

/// `RTM_NEWADDR`: an address added, or one in a dump.
const NEW_ADDRESS: u16 = 20;
/// `RTM_GETADDR`: the request for a dump.
const GET_ADDRESS: u16 = 22;
/// `NLMSG_DONE` and `NLMSG_ERROR`: the end of a dump, and its failure.
const DONE: u16 = 3;
const FAILED: u16 = 2;
/// `NLM_F_REQUEST | NLM_F_DUMP`.
const DUMP: u16 = 0x0001 | 0x0300;
/// `RTMGRP_IPV4_IFADDR`: the announcements of IPv4 addresses.
const IPV4_ADDRESSES: u32 = 0x10;
/// `AF_INET`.
const INET: u8 = 2;
/// `IFA_ADDRESS` and `IFA_LOCAL`: on a point-to-point link the first is the
/// other end's, the second this end's.
const ADDRESS: u16 = 1;
const LOCAL: u16 = 2;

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
        use atomos_syscall_process::Errno;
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
        // Bounded: announcements that never stop coming are asked about now
        // and again after the next, rather than read for ever.
        for _ in 0..64 {
            match atomos_syscall::net::recv(&self.socket.0, &mut buffer, RecvFlags::DONTWAIT) {
                Ok(_) | Err(Errno::NOBUFS | Errno::INTR) => {}
                Err(Errno::AGAIN) => return Ok(()),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
}

/// Whether a wait for an announcement ended as one does: nothing came
/// within the patience, or announcements were lost (`ENOBUFS`), which says
/// something changed.
fn waited_out(error: &std::io::Error) -> bool {
    error.kind() == ErrorKind::TimedOut
        || error.raw_os_error() == Some(atomos_syscall_process::Errno::NOBUFS.raw_os_error())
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
    let index = match atomos_syscall::net::netdevice::name_to_index(&socket, name) {
        Ok(index) => index,
        Err(atomos_syscall_process::Errno::NODEV) => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0))?;
    // nlmsghdr, then ifaddrmsg asking for IPv4.
    let mut request = Vec::with_capacity(24);
    request.extend_from_slice(&24u32.to_ne_bytes());
    request.extend_from_slice(&GET_ADDRESS.to_ne_bytes());
    request.extend_from_slice(&DUMP.to_ne_bytes());
    request.extend_from_slice(&1u32.to_ne_bytes());
    request.extend_from_slice(&0u32.to_ne_bytes());
    request.extend_from_slice(&[INET, 0, 0, 0]);
    request.extend_from_slice(&0u32.to_ne_bytes());
    atomos_syscall::net::sendto(&socket, &request, &SocketAddrNetlink::new(0, 0))?;
    let mut socket = Uninterrupted::new(Netlink(socket), Duration::from_secs(5));
    let mut found = Vec::new();
    let mut buffer = vec![0u8; 32 * 1024];
    loop {
        let received = socket.received(|socket| {
            Ok(atomos_syscall::net::recv(&socket.0, &mut buffer, RecvFlags::empty())?.0)
        })?;
        match addresses(&buffer[..received], index, &mut found) {
            Ok(true) => return Ok(found),
            Ok(false) => {}
            Err(error) => return Err(std::io::Error::other(error)),
        }
    }
}

/// The addresses of `index` in one read of netlink messages, added to
/// `found`; whether the dump is done.
///
/// # Errors
///
/// [`Unlisted`]: what the kernel answered instead.
pub fn addresses(messages: &[u8], index: u32, found: &mut Vec<Ipv4Addr>) -> Result<bool, Unlisted> {
    let mut at = 0;
    while at + 16 <= messages.len() {
        let length = u32::from_ne_bytes(ne(&messages[at..at + 4])) as usize;
        let kind = u16::from_ne_bytes([messages[at + 4], messages[at + 5]]);
        if length < 16 || at + length > messages.len() {
            return Err(Unlisted::Cut);
        }
        let message = &messages[at..at + length];
        match kind {
            DONE => return Ok(true),
            FAILED => return Err(Unlisted::Refused),
            NEW_ADDRESS if message.len() >= 24 => {
                let family = message[16];
                let interface = u32::from_ne_bytes(ne(&message[20..24]));
                if family == INET && interface == index {
                    found.extend(local(&message[24..]));
                }
            }
            _ => {}
        }
        at += length.next_multiple_of(4);
    }
    Ok(false)
}

/// This end's address, from an address message's attributes: the local one
/// where there is one, which a point-to-point link has beside the other end's.
fn local(mut attributes: &[u8]) -> Option<Ipv4Addr> {
    let (mut local, mut address) = (None, None);
    while attributes.len() >= 4 {
        let length = usize::from(u16::from_ne_bytes([attributes[0], attributes[1]]));
        let kind = u16::from_ne_bytes([attributes[2], attributes[3]]);
        if length < 4 || length > attributes.len() {
            break;
        }
        if length == 8 {
            let value = Ipv4Addr::new(attributes[4], attributes[5], attributes[6], attributes[7]);
            match kind {
                LOCAL => local = Some(value),
                ADDRESS => address = Some(value),
                _ => {}
            }
        }
        attributes = &attributes[length.next_multiple_of(4).min(attributes.len())..];
    }
    local.or(address)
}

fn ne(bytes: &[u8]) -> [u8; 4] {
    [bytes[0], bytes[1], bytes[2], bytes[3]]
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
    read(url, &body)
}

/// The address the body `url` answered with says: the address alone, in
/// IPv4's dotted form, with white space around it or none -- what an
/// address service answers (ipify's, icanhazip's).
///
/// # Errors
///
/// [`Error::NotAddress`] for a body that is anything else, said with the
/// body trimmed.
pub fn read(url: &str, body: &str) -> Result<Ipv4Addr, Error> {
    body.trim().parse().map_err(|_| Error::NotAddress {
        url: url.to_owned(),
        body: body.trim().to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use atomos_cryptography::tls::Socket as _;
    use atomos_syscall::net::Waiting;
    use atomos_syscall::net::sockopt::{self, Timeout as Direction};
    use atomos_testkit::timeout::Timeout;

    use super::{Error, Ipv4Addr, Netlink, addresses, private, read, waited_out};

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

    /// A netlink read: one `RTM_NEWADDR` for interface 3 on a point-to-point
    /// link -- the other end's address, then this end's -- one for
    /// interface 2, and the end of the dump.
    fn dumped() -> Vec<u8> {
        let mut out = Vec::new();
        for (index, attributes) in [
            (3u32, vec![(1u16, [10, 0, 0, 1]), (2, [203, 0, 113, 7])]),
            (2, vec![(2, [192, 168, 1, 5])]),
        ] {
            let mut message = Vec::new();
            message.extend_from_slice(&0u32.to_ne_bytes());
            message.extend_from_slice(&20u16.to_ne_bytes());
            message.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            message.extend_from_slice(&[2, 32, 0, 0]);
            message.extend_from_slice(&index.to_ne_bytes());
            for (kind, value) in attributes {
                message.extend_from_slice(&8u16.to_ne_bytes());
                message.extend_from_slice(&kind.to_ne_bytes());
                message.extend_from_slice(&value);
            }
            let length = u32::try_from(message.len()).expect("small");
            message[0..4].copy_from_slice(&length.to_ne_bytes());
            out.extend_from_slice(&message);
        }
        let mut done = vec![0u8; 20];
        done[0..4].copy_from_slice(&20u32.to_ne_bytes());
        done[4..6].copy_from_slice(&3u16.to_ne_bytes());
        out.extend_from_slice(&done);
        out
    }

    #[test]
    fn an_interface_s_address_is_its_own_end_of_the_link() {
        let mut found = Vec::new();
        assert_eq!(addresses(&dumped(), 3, &mut found), Ok(true));
        assert_eq!(found, [Ipv4Addr::new(203, 0, 113, 7)]);
        let mut other = Vec::new();
        assert_eq!(addresses(&dumped(), 2, &mut other), Ok(true));
        assert_eq!(other, [Ipv4Addr::new(192, 168, 1, 5)]);
    }

    #[test]
    fn a_message_cut_short_is_said_rather_than_read_past() {
        let mut found = Vec::new();
        let cut = &dumped()[..30];
        assert!(addresses(cut, 3, &mut found).is_err());
    }

    /// An address service's answer (partition, boundary; oracle: such a
    /// service answers the address alone in IPv4's dotted form, RFC 791
    /// section 3.2's four bytes): the address with white space around it or
    /// none is read; anything else -- an IPv6 address, an octet past 255,
    /// two addresses, words, nothing -- is refused, said with its URL and
    /// the body trimmed.
    #[test]
    fn an_answer_is_the_address_alone_and_anything_else_is_refused() {
        let url = "https://api.ipify.example/";
        for (body, address) in [
            ("203.0.113.7", Ipv4Addr::new(203, 0, 113, 7)),
            ("203.0.113.7\n", Ipv4Addr::new(203, 0, 113, 7)),
            (" \t0.0.0.0\r\n", Ipv4Addr::UNSPECIFIED),
            ("255.255.255.255", Ipv4Addr::BROADCAST),
        ] {
            assert_eq!(read(url, body).ok(), Some(address), "{body:?}");
        }
        for body in [
            "",
            " \n",
            "256.0.0.1",
            "2001:db8::7",
            "203.0.113.7 203.0.113.8",
            "203.0.113",
            "<html>203.0.113.7</html>",
        ] {
            let Err(Error::NotAddress {
                url: said,
                body: kept,
            }) = read(url, body)
            else {
                panic!("{body:?} read as an address");
            };
            assert_eq!((said.as_str(), kept.as_str()), (url, body.trim()));
        }
        assert_eq!(
            read(url, " words\n").map_err(|error| error.to_string()),
            Err(format!(
                "{url} answered \"words\", which is no IPv4 address"
            ))
        );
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
}
