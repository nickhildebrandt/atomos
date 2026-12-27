// SPDX-License-Identifier: Apache-2.0

//! The kernel asked over netlink as a test asks it: one socket of the
//! calling thread's network namespace and of one protocol, each request
//! framed and its answer read by the one netlink layer (`atomos-netlink`,
//! decision 0312) -- a request to its acknowledgement ([`Netlink::asked`]),
//! a dump to its end and again where the kernel changed it meanwhile
//! ([`Netlink::dumped`]), and a generic family's number as its controller
//! says it ([`Netlink::family`], decision 0360).
//!
//! The socket is the harness's own, as decision 0312 has every caller keep
//! its own socket and its own way of waiting: a test reads without waiting
//! on anything but the kernel, which answers a request within the `sendto`
//! that sends it (`netlink_unicast` runs its handler in the sender's
//! context) and a dump part by part as it is read. A program's socket --
//! the Network Manager's, which polls beside its other descriptors and
//! follows the generic families' controller -- is the program's, and no
//! test links it (CONTRIBUTING §5d rule 4).
//!
//! ```no_run
//! use atomos_netlink::generic::controller;
//! use atomos_syscall::net::netlink::GENERIC;
//! use atomos_testkit::netlink::Netlink;
//!
//! // The controller of the generic families answers by its own number.
//! let mut kernel = Netlink::new(GENERIC)?;
//! assert_eq!(kernel.family("nlctrl")?, controller::NUMBER);
//! # Ok::<(), std::io::Error>(())
//! ```

use std::io;
use std::os::fd::OwnedFd;

use atomos_netlink::generic::Generic;
use atomos_netlink::generic::controller::{self, Controller};
use atomos_netlink::{
    Answer, Heard, NLM_F_DUMP, NetlinkDeserializable, NetlinkSerializable, Requests,
};
use atomos_syscall::net::netlink::SocketAddrNetlink;
use atomos_syscall::net::{Protocol, RecvFlags, Waiting};
use netlink_packet_core::NLM_F_ACK;

/// A netlink socket of one protocol, asked one request at a time.
#[derive(Debug)]
pub struct Netlink {
    socket: OwnedFd,
    requests: Requests,
    /// Where each datagram is read, as large as the largest so far.
    buffer: Vec<u8>,
}

impl Netlink {
    /// A socket of `protocol` -- `atomos_syscall::net::netlink::ROUTE`,
    /// `GENERIC` -- in the calling thread's network namespace.
    ///
    /// # Errors
    ///
    /// What the kernel said: a sandbox that refuses netlink sockets.
    pub fn new(protocol: Protocol) -> Result<Self, io::Error> {
        Ok(Self {
            socket: atomos_syscall::net::netlink::socket(protocol, Waiting::Blocks)?,
            requests: Requests::default(),
            buffer: Vec::new(),
        })
    }

    /// `message` asked of the kernel with `flags` and `NLM_F_ACK`, each
    /// message of its answer handed to `each`, and its acknowledgement
    /// waited for.
    ///
    /// # Errors
    ///
    /// The kernel's refusal, by its errno, an answer that
    /// cannot be read as `A`'s, the end of a dump where an acknowledgement
    /// was asked for, or the socket's own failure.
    pub fn asked<S: NetlinkSerializable, A: NetlinkDeserializable>(
        &mut self,
        message: S,
        flags: u16,
        each: impl FnMut(A),
    ) -> Result<(), io::Error> {
        match self.answered(message, NLM_F_ACK | flags, each)?.0 {
            Heard::Acknowledged => Ok(()),
            _ => Err(io::Error::other(
                "the end of a dump, where an acknowledgement was asked for",
            )),
        }
    }

    /// Every message of `A`'s the kernel answers the dump `message` with,
    /// asked again where the kernel changed what it dumped while it was
    /// read (`atomos_netlink::redumped`).
    ///
    /// # Errors
    ///
    /// The kernel's refusal, an answer that cannot be read as `A`'s, a dump
    /// the kernel changed every time it was read, or the socket's own
    /// failure.
    pub fn dumped<S: NetlinkSerializable + Clone, A: NetlinkDeserializable>(
        &mut self,
        message: &S,
    ) -> Result<Vec<A>, io::Error> {
        atomos_netlink::redumped(|| {
            let mut messages = Vec::new();
            let (_, answer) =
                self.answered(message.clone(), NLM_F_DUMP, |each| messages.push(each))?;
            Ok::<_, io::Error>((messages, answer))
        })
    }

    /// The number the generic family named `name` has in this namespace,
    /// as its controller says it: a socket of the generic protocol's.
    ///
    /// # Errors
    ///
    /// The controller's refusal -- `ENOENT` where no family of that name is
    /// registered, its module not loaded --, an answer that names no such
    /// family, and what [`Netlink::asked`] fails with.
    pub fn family(&mut self, name: &str) -> Result<u16, io::Error> {
        let mut number = None;
        self.asked(
            controller::family(name).map_err(io::Error::other)?,
            0,
            |answer: Generic<Controller>| {
                if let Controller::Family(described) = answer.message
                    && described.name == name
                {
                    number = Some(described.number);
                }
            },
        )?;
        number.ok_or_else(|| io::Error::other(format!("the controller named no family {name}")))
    }

    /// `message` sent with `flags`, and its answer read to its end, each of
    /// its messages handed to `each`: how it ended, and the answer read,
    /// which says whether the kernel changed a dump meanwhile.
    #[expect(
        clippy::disallowed_methods,
        reason = "the test kit asks the kernel's route and generic families of its namespace over netlink (ci/raw-datagram-senders.tsv)"
    )]
    fn answered<S: NetlinkSerializable, A: NetlinkDeserializable>(
        &mut self,
        message: S,
        flags: u16,
        mut each: impl FnMut(A),
    ) -> Result<(Heard, Answer), io::Error> {
        let request = self.requests.framed(message, flags);
        atomos_syscall::net::sendto(&self.socket, request.bytes(), &SocketAddrNetlink::new(0, 0))?;
        let mut answer = request.answer();
        loop {
            let size = self.whole()?;
            match answer.read(&self.buffer[..size], &mut each)? {
                Heard::Continues => {}
                ended => return Ok((ended, answer)),
            }
        }
    }

    /// The next datagram read whole into the buffer, however large: a peek
    /// says the size it truly has (`MSG_TRUNC`), and the buffer grows to it
    /// before it is read.
    fn whole(&mut self) -> Result<usize, io::Error> {
        let (_, size) = atomos_syscall::net::recv(
            &self.socket,
            &mut self.buffer[..],
            RecvFlags::PEEK | RecvFlags::TRUNC,
        )?;
        if size > self.buffer.len() {
            self.buffer = vec![0; size];
        }
        let (size, _) =
            atomos_syscall::net::recv(&self.socket, &mut self.buffer[..], RecvFlags::empty())?;
        Ok(size)
    }
}

#[cfg(test)]
mod tests {
    use atomos_netlink::generic::Generic;
    use atomos_netlink::generic::controller::{self, Controller};
    use atomos_syscall::net::netlink::{GENERIC, ROUTE};
    use netlink_packet_route::RouteNetlinkMessage;
    use netlink_packet_route::link::{LinkAttribute, LinkMessage};

    use super::Netlink;

    /// Verifies: decision 0360 §2. Technique: example, the controller and a
    /// family every kernel of atomos registers. Oracle: specification --
    /// the controller answers by its own number, 0x10 (`GENL_ID_CTRL`), and
    /// names ethtool's by a number of its own.
    #[test]
    fn a_generic_family_s_number_is_the_one_its_controller_says() {
        let mut kernel = Netlink::new(GENERIC).expect("a generic netlink socket");
        assert_eq!(
            kernel.family("nlctrl").expect("the controller"),
            controller::NUMBER
        );
        let ethtool = kernel.family("ethtool").expect("ethtool's family");
        assert_ne!(ethtool, controller::NUMBER);
        // Asked twice, the same number: each answer read to its end.
        assert_eq!(kernel.family("ethtool").expect("again"), ethtool);
    }

    /// Verifies: decision 0312 §1. Technique: equivalence partitioning -- a
    /// family no module registers. Oracle: specification, the kernel's
    /// `ENOENT` (`genl_family_rcv_msg`'s `ctrl_getfamily`).
    #[test]
    fn a_family_nobody_registered_is_refused_by_the_kernel() {
        let mut kernel = Netlink::new(GENERIC).expect("a generic netlink socket");
        let refused = kernel.family("atomos-none").expect_err("no such family");
        assert_eq!(
            refused.raw_os_error(),
            Some(2),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: decision 0360 §2. Technique: boundary value -- a name
    /// holding a NUL, which the kernel reads only up to it. Oracle:
    /// specification -- the controller's policy reads the name as a string
    /// ended by its first NUL (`NLA_NUL_STRING`, lib/nlattr.c) and answers
    /// with the family of that shorter name, nlctrl's, which is not the
    /// family asked for.
    #[test]
    fn a_name_the_kernel_reads_short_is_no_family_of_that_name() {
        let mut kernel = Netlink::new(GENERIC).expect("a generic netlink socket");
        let refused = kernel
            .family("nlctrl\0atomos")
            .expect_err("another family's answer");
        let said = atomos_error::said(&refused);
        assert!(
            said.contains("the controller named no family nlctrl"),
            "{said}"
        );
    }

    /// Verifies: decision 0312 §1. Technique: example, two dumps of one
    /// socket. Oracle: specification -- the controller's dump lists every
    /// family, itself among them, and the loopback is in every network
    /// namespace's dump of its links.
    #[test]
    fn a_dump_is_read_to_its_end_and_the_socket_asked_again() {
        let mut kernel = Netlink::new(GENERIC).expect("a generic netlink socket");
        let request = controller::family("nlctrl").expect("written");
        let families: Vec<Generic<Controller>> = kernel.dumped(&request).expect("every family");
        assert!(
            families.iter().any(|family| matches!(
                &family.message,
                Controller::Family(described) if described.name == "ethtool"
            )),
            "{families:?}"
        );
        let mut links = Netlink::new(ROUTE).expect("a route netlink socket");
        let dumped: Vec<RouteNetlinkMessage> = links
            .dumped(&RouteNetlinkMessage::GetLink(LinkMessage::default()))
            .expect("every link");
        assert!(
            dumped.iter().any(|link| matches!(
                link,
                RouteNetlinkMessage::NewLink(link)
                    if link.attributes.contains(&LinkAttribute::IfName("lo".to_owned()))
            )),
            "{dumped:?}"
        );
    }

    /// Verifies: decision 0312 §1. Technique: equivalence partitioning -- a
    /// dump's request asked for an acknowledgement. Oracle: specification,
    /// netlink(7): a dump ends with `NLMSG_DONE`, which no acknowledgement
    /// is.
    #[test]
    fn a_dump_where_an_acknowledgement_was_asked_for_is_refused() {
        let mut links = Netlink::new(ROUTE).expect("a route netlink socket");
        let refused = links
            .asked(
                RouteNetlinkMessage::GetLink(LinkMessage::default()),
                atomos_netlink::NLM_F_DUMP,
                drop::<RouteNetlinkMessage>,
            )
            .expect_err("a dump's end");
        let said = atomos_error::said(&refused);
        assert!(
            said.contains("where an acknowledgement was asked for"),
            "{said}"
        );
    }
}
