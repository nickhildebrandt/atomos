// SPDX-License-Identifier: Apache-2.0

//! The wait for a bond's cards (decision 0086; the owner's rule against
//! polling, D-20261223-0720-2): a network on a bond is attached for once
//! the bond holds every card the machine's binding names, and a card that
//! does not come is a fault of the hardware, said as such (Q-499, Q-517),
//! never waited for in steps.
//!
//! **Level-triggered, as the Network Manager hears the kernel.** A socket
//! joins route netlink's group of links (`RTNLGRP_LINK`, rtnetlink(7))
//! before the kernel is first asked; then the links are dumped
//! (`RTM_GETLINK`) and judged, and judged again after each announcement --
//! an `RTM_NEWLINK` of a card whose `IFLA_MASTER` the bond became, or any
//! other, or an overrun -- until the bond holds every card or the one
//! deadline has passed. An announcement is a reason to look again, never
//! read as a state of its own, so that none can be missed between the
//! look and the wait.
//!
//! **A card is the bond's by what the kernel says of it in the same
//! answer.** Its `IFLA_MASTER` is the bond's index, and it is the socket
//! the binding names: by the hardware address the bond holds it by
//! (`IFLA_BOND_SLAVE_PERM_HWADDR`, the address it came with; the bond
//! gives it the bond's own), or by its PCI slot, which its device has from
//! the card's first moment ([`ports::card`]). sysfs' `bonding_slave`
//! directory, which the poll this replaces read, is made after the kernel
//! announces the card the bond's, so a look at the announcement could find
//! it missing and wait out the deadline for an announcement that never
//! comes; the dump has the address from the moment the bond holds the card.

use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::Instant;

use atomos_netlink::route::{self, LinkMessage, RouteNetlinkMessage};
use atomos_netlink::{Answer, Heard, Interrupted, Requests, flags};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::netlink::{ROUTE, SocketAddrNetlink, socket};
use atomos_syscall::net::{RecvFlags, Waiting};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::xdp::ports;

/// `RTNLGRP_LINK`'s bit among a socket's groups: the announcements of
/// links made, changed and taken away.
const LINKS: u32 = 1;

/// A link as the wait judges it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Its index.
    pub index: u32,
    /// Its name.
    pub name: String,
    /// The index of the bond or bridge it is a member of.
    pub master: Option<u32>,
    /// The hardware address a bond holds it by, the one it came with
    /// (`IFLA_BOND_SLAVE_PERM_HWADDR`): none where no bond holds it.
    pub held: Option<Vec<u8>>,
}

impl Member {
    /// What the kernel says of a link, as the wait judges it, read by the
    /// one reader of a link every program asks (`route::link`); none for a
    /// message with no name, or whose attributes cannot be read -- one of
    /// the kernel's answer was refused as it was read.
    #[must_use]
    pub fn of(message: &LinkMessage) -> Option<Self> {
        route::link(message).map(|link| Self {
            index: link.index,
            name: link.name,
            master: link.master,
            held: link.bond_address,
        })
    }

    /// The link a message of route netlink says, where it says one.
    #[must_use]
    pub fn told(message: &RouteNetlinkMessage) -> Option<Self> {
        match message {
            RouteNetlinkMessage::NewLink(link) => Self::of(link),
            _ => None,
        }
    }
}

/// What the kernel says of its links, and when they change.
pub trait Links {
    /// What it fails with.
    type Error: std::error::Error + 'static;

    /// Every link, as the kernel says it now.
    ///
    /// # Errors
    ///
    /// Where the kernel does not say them.
    fn members(&mut self) -> Result<Vec<Member>, Self::Error>;

    /// Returned once the kernel announced a change of its links -- at once
    /// where one was announced since the last call -- or once `until` has
    /// passed.
    ///
    /// # Errors
    ///
    /// Where the announcements cannot be waited for.
    fn announced(&mut self, until: Instant) -> Result<(), Self::Error>;
}

/// The sockets of `sockets` that no card of the bond at `bond` is, as
/// `members` and the interfaces under `interfaces` say: a card by its
/// PCI slot ([`ports::card`]) or by the address the bond holds it by.
#[must_use]
pub fn unheld(sockets: &[String], bond: u32, members: &[Member], interfaces: &Path) -> Vec<String> {
    sockets
        .iter()
        .filter(|socket| {
            let slot = socket
                .starts_with("pci-")
                .then(|| ports::card(interfaces, socket))
                .flatten();
            let address = address(socket);
            !members.iter().any(|member| {
                member.master == Some(bond)
                    && (slot == Some(member.index)
                        || member.held.is_some() && member.held == address)
            })
        })
        .cloned()
        .collect()
}

/// The bytes of the hardware address the binding writes as `socket` --
/// pairs of hexadecimal digits, by colons, in either case -- and none
/// where it writes none: a PCI slot.
fn address(socket: &str) -> Option<Vec<u8>> {
    socket
        .split(':')
        .map(|pair| {
            (pair.len() == 2 && pair.bytes().all(|digit| digit.is_ascii_hexdigit()))
                .then(|| u8::from_str_radix(pair, 16).ok())
                .flatten()
        })
        .collect()
}

/// Waits until the bond at `bond` holds a card of each of `sockets`, as
/// `links` says, or `deadline` has passed: the sockets it holds none of
/// then, none where it holds all. Looked at first, then again after each
/// announcement, and once more at the deadline.
///
/// # Errors
///
/// Where `links` fails.
pub fn waited<L: Links + ?Sized>(
    sockets: &[String],
    bond: u32,
    links: &mut L,
    interfaces: &Path,
    deadline: Instant,
) -> Result<Vec<String>, L::Error> {
    loop {
        let unheld = unheld(sockets, bond, &links.members()?, interfaces);
        if unheld.is_empty() || Instant::now() >= deadline {
            return Ok(unheld);
        }
        links.announced(deadline)?;
    }
}

/// Why the kernel's links are not known.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A socket of route netlink that could not be made, bound, written or
    /// read, or waited on: what it refused, and why.
    #[error("route netlink's socket refused {0}")]
    Socket(&'static str, #[source] Errno),
    /// An answer that is none.
    #[error("the kernel's links were not dumped")]
    Answer(#[source] atomos_netlink::Error),
    /// A dump the kernel changed every time.
    #[error(transparent)]
    Interrupted(#[from] Interrupted),
}

impl Error {
    /// What makes the kernel's refusal of `what` on a socket this error.
    fn refused(what: &'static str) -> impl FnOnce(Errno) -> Self {
        move |error| Self::Socket(what, error)
    }
}

/// The kernel's links over route netlink: a socket in the group of links,
/// bound before anything is asked, and one for the dumps.
#[derive(Debug)]
pub struct Rtnetlink {
    announcements: OwnedFd,
    requests: OwnedFd,
    numbered: Requests,
    buffer: Vec<u8>,
}

impl Rtnetlink {
    /// The kernel of the network namespace the process is in, its links'
    /// announcements heard from now on.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`].
    pub fn new() -> Result<Self, Error> {
        let bound = |groups: u32, waiting: Waiting| {
            let fd = socket(ROUTE, waiting).map_err(Error::refused("a socket"))?;
            atomos_syscall::net::bind(&fd, &SocketAddrNetlink::new(0, groups))
                .map_err(Error::refused("its address"))?;
            Ok::<OwnedFd, Error>(fd)
        };
        Ok(Self {
            announcements: bound(LINKS, Waiting::Returns)?,
            requests: bound(0, Waiting::Blocks)?,
            numbered: Requests::default(),
            buffer: Vec::new(),
        })
    }

    /// One datagram of the requests' socket read whole, however large: its
    /// size peeked at first, and the buffer grown to it.
    fn received(&mut self) -> Result<usize, Error> {
        let (_, size) = atomos_syscall::net::recv(
            &self.requests,
            &mut self.buffer[..],
            RecvFlags::PEEK | RecvFlags::TRUNC,
        )
        .map_err(Error::refused("a read"))?;
        if size > self.buffer.len() {
            self.buffer.resize(size, 0);
        }
        let (size, _) =
            atomos_syscall::net::recv(&self.requests, &mut self.buffer[..], RecvFlags::empty())
                .map_err(Error::refused("a read"))?;
        Ok(size)
    }

    /// One dump of every link: its members, and the answer they were read
    /// by.
    fn dumped(&mut self) -> Result<(Vec<Member>, Answer), Error> {
        let request = self.numbered.framed(
            &RouteNetlinkMessage::GetLink(LinkMessage::default()),
            flags::DUMP,
        );
        atomos_syscall::net::sendto(
            &self.requests,
            request.bytes(),
            &SocketAddrNetlink::new(0, 0),
        )
        .map_err(Error::refused("a request"))?;
        let mut answer = request.answer();
        let mut members = Vec::new();
        while self.read(&mut answer, &mut members)? == Heard::Continues {}
        Ok((members, answer))
    }

    /// One datagram of the answer `answer` read, each link it says added to
    /// `members`: whether the answer continues. A link whose message cannot
    /// be read -- a bond member's data that does not hold together among
    /// them -- refuses the answer, as the route family's reader refuses it
    /// for every reader alike.
    fn read(&mut self, answer: &mut Answer, members: &mut Vec<Member>) -> Result<Heard, Error> {
        let size = self.received()?;
        answer
            .read(&self.buffer[..size], |message: RouteNetlinkMessage| {
                members.extend(Member::told(&message));
            })
            .map_err(Error::Answer)
    }

    /// Every announcement waiting taken and let go unread: it is a reason
    /// to look, never what is looked at. An overrun -- announcements lost --
    /// is as good a reason as any, and taken as one.
    fn drained(&mut self) -> Result<(), Error> {
        loop {
            match atomos_syscall::net::recv(&self.announcements, &mut [], RecvFlags::DONTWAIT) {
                Err(Errno::AGAIN) => return Ok(()),
                Ok(_) | Err(Errno::NOBUFS) => {}
                Err(error) => return Err(Error::Socket("a read", error)),
            }
        }
    }
}

impl Links for Rtnetlink {
    type Error = Error;

    fn members(&mut self) -> Result<Vec<Member>, Error> {
        atomos_netlink::redumped(|| self.dumped())
    }

    fn announced(&mut self, until: Instant) -> Result<(), Error> {
        // Back at once where one waits, at the deadline at the latest -- the
        // time left counted again after a signal cut the wait short.
        let mut watched = [PollFd::new(&self.announcements, PollFlags::IN)];
        atomos_syscall::io::retry_on_intr(|| {
            let left = Timespec::from(until.saturating_duration_since(Instant::now()));
            atomos_syscall::event::poll(&mut watched, Some(&left))
        })
        .map_err(Error::refused("a wait"))?;
        self.drained()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::path::Path;
    use std::time::Instant;

    use atomos_netlink::Payload as _;
    use atomos_netlink::attributes::Writer;
    use atomos_netlink::route::{
        LinkMessage, RouteMessage, RouteNetlinkMessage, bond_port, link_attribute, link_information,
    };

    use super::{Links, Member, unheld, waited};

    /// A kernel whose links are each of `looks` in turn, the last for
    /// good, a change announced -- the next look -- while one is left
    /// before the deadline; and how often it was asked and waited on.
    #[derive(Debug)]
    struct Told {
        looks: VecDeque<Vec<Member>>,
        asked: u32,
        waited: u32,
    }

    #[derive(Debug, thiserror::Error)]
    #[error("refused")]
    struct Refused;

    impl Links for Told {
        type Error = Refused;

        fn members(&mut self) -> Result<Vec<Member>, Refused> {
            self.asked += 1;
            self.looks.front().cloned().ok_or(Refused)
        }

        fn announced(&mut self, until: Instant) -> Result<(), Refused> {
            self.waited += 1;
            if self.looks.len() > 1 && Instant::now() < until {
                self.looks.pop_front();
            }
            Ok(())
        }
    }

    fn member(index: u32, master: Option<u32>, held: Option<[u8; 6]>) -> Member {
        Member {
            index,
            name: format!("eth{index}"),
            master,
            held: held.map(|address| address.to_vec()),
        }
    }

    fn sockets(written: &[&str]) -> Vec<String> {
        written.iter().map(|socket| (*socket).to_owned()).collect()
    }

    const FIRST: [u8; 6] = [0x52, 0x54, 0, 0, 0, 1];
    const SECOND: [u8; 6] = [0x52, 0x54, 0, 0, 0, 2];

    #[test]
    fn a_card_is_the_bond_s_by_its_master_and_the_address_it_came_with() {
        // The address as the binding writes it, in either case.
        let upper = [member(5, Some(4), Some([0x52, 0x54, 0, 0, 0, 0x0a]))];
        let none = Path::new("/nonexistent");
        assert_eq!(
            unheld(&sockets(&["52:54:00:00:00:0A"]), 4, &upper, none),
            sockets(&[])
        );
        assert_eq!(
            unheld(&sockets(&["52:54:00:00:00:0g"]), 4, &upper, none),
            sockets(&["52:54:00:00:00:0g"])
        );
        let named = sockets(&["52:54:00:00:00:01", "52:54:00:00:00:02"]);
        let members = [member(5, Some(4), Some(FIRST)), member(6, None, None)];
        assert_eq!(
            unheld(&named, 4, &members, none),
            sockets(&["52:54:00:00:00:02"])
        );
        // Held by another bond, or by this one under the bond's address.
        let members = [
            member(5, Some(4), Some(FIRST)),
            member(6, Some(9), Some(SECOND)),
        ];
        assert_eq!(
            unheld(&named, 4, &members, none),
            sockets(&["52:54:00:00:00:02"])
        );
        let members = [
            member(5, Some(4), Some(FIRST)),
            member(6, Some(4), Some(SECOND)),
        ];
        assert_eq!(unheld(&named, 4, &members, none), sockets(&[]));
        assert_eq!(unheld(&[], 4, &[], none), sockets(&[]));
    }

    #[test]
    fn a_card_is_the_bond_s_by_its_pci_slot() {
        let root = tempfile::tempdir().expect("a directory");
        let net = root.path().join("net");
        let at = net.join("eth6");
        std::fs::create_dir_all(&at).expect("the interface");
        std::fs::write(at.join("ifindex"), "6\n").expect("its index");
        let device = root.path().join("devices/pci0000:00/0000:00:06.0/virtio1");
        std::fs::create_dir_all(&device).expect("its device");
        std::os::unix::fs::symlink(&device, at.join("device")).expect("its device's link");
        let named = sockets(&["pci-0000:00:06.0"]);
        assert_eq!(
            unheld(&named, 4, &[member(6, Some(4), None)], &net),
            sockets(&[])
        );
        assert_eq!(unheld(&named, 4, &[member(6, None, None)], &net), named);
        assert_eq!(unheld(&named, 4, &[member(7, Some(4), None)], &net), named);
    }

    #[test]
    fn the_wait_ends_with_the_look_after_the_announcement_that_completes_the_bond() {
        let named = sockets(&["52:54:00:00:00:01", "52:54:00:00:00:02"]);
        let mut told = Told {
            looks: VecDeque::from([
                vec![member(5, None, None), member(6, None, None)],
                vec![member(5, Some(4), Some(FIRST)), member(6, None, None)],
                vec![
                    member(5, Some(4), Some(FIRST)),
                    member(6, Some(4), Some(SECOND)),
                ],
            ]),
            asked: 0,
            waited: 0,
        };
        let deadline = Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration();
        let unheld = waited(&named, 4, &mut told, Path::new("/nonexistent"), deadline);
        assert_eq!(unheld.expect("judged"), sockets(&[]));
        assert_eq!((told.asked, told.waited), (3, 2));
    }

    #[test]
    fn a_card_that_never_comes_is_named_at_the_deadline() {
        let named = sockets(&["52:54:00:00:00:01", "52:54:00:00:00:02"]);
        let mut told = Told {
            looks: VecDeque::from([vec![member(5, Some(4), Some(FIRST))]]),
            asked: 0,
            waited: 0,
        };
        let unheld = waited(
            &named,
            4,
            &mut told,
            Path::new("/nonexistent"),
            Instant::now(),
        );
        assert_eq!(unheld.expect("judged"), sockets(&["52:54:00:00:00:02"]));
        // The deadline passed: looked at once, and not waited.
        assert_eq!((told.asked, told.waited), (1, 0));
        let mut refusing = Told {
            looks: VecDeque::new(),
            asked: 0,
            waited: 0,
        };
        assert!(waited(&named, 4, &mut refusing, Path::new("/"), Instant::now()).is_err());
    }

    /// A kernel whose links are each of `looks` in turn, the last for good,
    /// whose wait is route netlink's own over a socket of announcements no
    /// one sends on: every wait runs out at its deadline, nothing heard.
    struct Quiet {
        kernel: super::Rtnetlink,
        looks: VecDeque<Vec<Member>>,
        asked: u32,
        waited: u32,
    }

    impl Links for Quiet {
        type Error = super::Error;

        fn members(&mut self) -> Result<Vec<Member>, super::Error> {
            self.asked += 1;
            Ok(self.looks.front().cloned().unwrap_or_default())
        }

        fn announced(&mut self, until: Instant) -> Result<(), super::Error> {
            self.waited += 1;
            self.kernel.announced(until)?;
            if self.looks.len() > 1 {
                self.looks.pop_front();
            }
            Ok(())
        }
    }

    /// The wait runs out at a deadline still to come with nothing
    /// announced: it waited to the deadline -- a lower bound, which load
    /// only lengthens -- and judges the look after it, never the one
    /// before: a card that joined meanwhile, announced or not, is held, and
    /// one that did not is named.
    #[test]
    fn a_wait_that_runs_out_judges_the_look_after_its_deadline() {
        let named = sockets(&["52:54:00:00:00:01", "52:54:00:00:00:02"]);
        let first = vec![member(5, Some(4), Some(FIRST)), member(6, None, None)];
        let both = vec![
            member(5, Some(4), Some(FIRST)),
            member(6, Some(4), Some(SECOND)),
        ];
        for (looks, named_at_the_end) in [
            (vec![first.clone(), both], sockets(&[])),
            (vec![first], sockets(&["52:54:00:00:00:02"])),
        ] {
            // The other end held, so that the socket stays open and quiet.
            let (announcements, _kernel) =
                std::os::unix::net::UnixDatagram::pair().expect("a pair of sockets");
            let mut quiet = Quiet {
                kernel: super::Rtnetlink {
                    announcements: announcements.into(),
                    requests: std::fs::File::open("/dev/null").expect("/dev/null").into(),
                    numbered: atomos_netlink::Requests::default(),
                    buffer: Vec::new(),
                },
                looks: VecDeque::from(looks),
                asked: 0,
                waited: 0,
            };
            let deadline = Instant::now() + std::time::Duration::from_millis(50);
            let unheld = waited(&named, 4, &mut quiet, Path::new("/nonexistent"), deadline);
            assert!(Instant::now() >= deadline);
            assert_eq!(unheld.expect("judged"), named_at_the_end);
            // One look before the wait, the wait run out, one look after.
            assert_eq!((quiet.asked, quiet.waited), (2, 1));
        }
    }

    /// A route netlink over descriptors that are no sockets: each call
    /// refused, and said as the socket's refusal.
    #[test]
    fn a_socket_that_refuses_is_said_as_such() {
        let none = || -> std::os::fd::OwnedFd {
            std::fs::File::open("/dev/null").expect("/dev/null").into()
        };
        let mut links = super::Rtnetlink {
            announcements: none(),
            requests: none(),
            numbered: atomos_netlink::Requests::default(),
            buffer: Vec::new(),
        };
        let far = Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration();
        for said in [
            atomos_error::said(&links.members().expect_err("no socket")),
            atomos_error::said(&links.announced(far).expect_err("no socket")),
            atomos_error::said(&links.received().expect_err("no socket")),
        ] {
            assert!(
                said.starts_with("route netlink's socket refused a ")
                    && said.ends_with("Socket operation on non-socket (os error 88)"),
                "{said}"
            );
        }
        // A socket of the kernel's: the links of the network the test is
        // in, its loopback among them.
        let mut links = super::Rtnetlink::new().expect("route netlink");
        let members = links.members().expect("the links");
        assert!(
            members.iter().any(|member| member.name == "lo"),
            "{members:?}"
        );
    }

    /// Announcements on a socket of datagrams that stands for the group's:
    /// a wait at a deadline passed over at once, and one with announcements
    /// waiting over at once too, every one of them taken, unread.
    #[test]
    fn an_announcement_ends_the_wait_and_is_taken_unread() {
        let (announcements, kernel) =
            std::os::unix::net::UnixDatagram::pair().expect("a pair of sockets");
        let mut links = super::Rtnetlink {
            announcements: announcements.into(),
            requests: std::fs::File::open("/dev/null").expect("/dev/null").into(),
            numbered: atomos_netlink::Requests::default(),
            buffer: Vec::new(),
        };
        links.announced(Instant::now()).expect("over");
        for _ in 0..2 {
            kernel.send(b"RTM_NEWLINK").expect("announced");
        }
        let far = Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration();
        links.announced(far).expect("heard");
        assert!(Instant::now() < far);
        // Both taken: nothing waits any more.
        assert_eq!(
            atomos_syscall::net::recv(
                &links.announcements,
                &mut [0_u8; 16],
                atomos_syscall::net::RecvFlags::DONTWAIT
            ),
            Err(atomos_syscall_process::Errno::AGAIN)
        );
    }

    /// A link's message of `index`, its attributes as `write` writes them.
    fn link(index: u32, write: impl FnOnce(&mut Writer)) -> LinkMessage {
        let mut writer = Writer::new();
        write(&mut writer);
        LinkMessage {
            index,
            attributes: writer.bytes().expect("written").into_vec(),
            ..LinkMessage::default()
        }
    }

    #[test]
    fn a_member_is_read_from_what_the_kernel_says_of_a_link() {
        let mut port = Writer::new();
        // IFLA_BOND_SLAVE_LINK_FAILURE_COUNT beside the address.
        port.u32(3, 0).put(bond_port::PERMANENT_ADDRESS, &SECOND);
        let port = port.bytes().expect("written");
        let message = link(6, |writer| {
            // The link's own kind beside its port's, which the member's
            // reading passes over.
            let mut information = Writer::new();
            information
                .string(link_information::KIND, "veth")
                .string(link_information::PORT_KIND, "bond")
                .put(link_information::PORT_DATA, &port);
            writer
                .string(link_attribute::NAME, "eth6")
                .u32(link_attribute::MASTER, 4)
                .put(
                    link_attribute::INFORMATION,
                    &information.bytes().expect("written"),
                )
                .u32(link_attribute::MTU, 1500);
        });
        assert_eq!(Member::of(&message), Some(member(6, Some(4), Some(SECOND))));
        // A link told by a message of route netlink, and none by another.
        assert_eq!(
            Member::told(&RouteNetlinkMessage::NewLink(message)),
            Some(member(6, Some(4), Some(SECOND)))
        );
        assert_eq!(
            Member::told(&RouteNetlinkMessage::NewRoute(RouteMessage::default())),
            None
        );
        // A link of no bond: no master, no address held.
        let alone = link(3, |writer| {
            let mut information = Writer::new();
            information.put(link_information::PORT_DATA, &[1]);
            writer
                .string(link_attribute::NAME, "eth3")
                .u32(link_attribute::MASTER, 0)
                .put(
                    link_attribute::INFORMATION,
                    &information.bytes().expect("written"),
                );
        });
        assert_eq!(Member::of(&alone), Some(member(3, None, None)));
        // A named link whose bond member's data does not hold together is
        // no member.
        let broken = link(7, |writer| {
            let mut information = Writer::new();
            information
                .string(link_information::PORT_KIND, "bond")
                .put(link_information::PORT_DATA, &[9, 0, 4, 0]);
            writer.string(link_attribute::NAME, "eth7").put(
                link_attribute::INFORMATION,
                &information.bytes().expect("written"),
            );
        });
        assert_eq!(Member::of(&broken), None);
    }

    /// Verifies: REQ-FIREWALL-214, REQ-NETLINK-4. Technique: boundary. Oracle: specification.
    /// A link of the dump whose bond member's data does not hold together
    /// refuses the answer as one that cannot be read, never read as a link
    /// no bond holds.
    #[test]
    fn a_link_that_cannot_be_read_as_a_member_refuses_the_dump() {
        let (requests, kernel) =
            std::os::unix::net::UnixDatagram::pair().expect("a pair of sockets");
        let mut links = super::Rtnetlink {
            announcements: std::fs::File::open("/dev/null").expect("/dev/null").into(),
            requests: requests.into(),
            numbered: atomos_netlink::Requests::default(),
            buffer: Vec::new(),
        };
        let request = atomos_netlink::Requests::default().framed(
            &RouteNetlinkMessage::GetLink(LinkMessage::default()),
            atomos_netlink::flags::DUMP,
        );
        let broken = link(7, |writer| {
            let mut information = Writer::new();
            information
                .string(link_information::PORT_KIND, "bond")
                .put(link_information::PORT_DATA, &[9, 0, 4, 0]);
            writer.string(link_attribute::NAME, "eth7").put(
                link_attribute::INFORMATION,
                &information.bytes().expect("written"),
            );
        });
        let told = RouteNetlinkMessage::NewLink(broken);
        let mut payload = atomos_netlink::Buffer::new();
        told.write(&mut payload);
        let datagram = atomos_netlink::frame(
            told.message_type(),
            atomos_netlink::flags::MULTIPART,
            request.sequence(),
            &payload,
        );
        kernel.send(&datagram).expect("answered");
        let mut members = Vec::new();
        let read = links.read(&mut request.answer(), &mut members);
        assert!(
            matches!(
                read,
                Err(super::Error::Answer(atomos_netlink::Error::Undecodable))
            ),
            "{read:?}"
        );
    }
}
