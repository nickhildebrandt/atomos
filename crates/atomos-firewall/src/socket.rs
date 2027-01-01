// SPDX-License-Identifier: Apache-2.0

//! A netlink socket as the packet filter's owner speaks on it, and every
//! program of atomos that writes the packet filter with it (the pods'
//! bridge's plugin, `atomos-pod-ports`): a transaction of `nf_tables`
//! committed whole or refused at its change, a dump read to its end --
//! of `nf_tables`' tables, sets and elements, or, on a socket of the route
//! family, of the links a set's elements name --, and one request answered
//! by its acknowledgement, as the plugin's change of the pods' bridge. One sender, written once
//! (CONTRIBUTING §5d rule 28); `atomos-netlink` frames and reads, this
//! socket sends and receives.
//!
//! The socket never waits: `nf_tables` answers a batch within the
//! `sendmsg` that carries it and each part of a dump within the receive
//! before it, so an answer missing when it is read is a fault said at once
//! ([`Error::Unanswered`]), never waited for. Its buffers are made as large
//! as each transaction and its answers need before it is sent ([`Room`]):
//! within the system's ceilings by any process, beyond them forced by the
//! caller's `CAP_NET_ADMIN` ([`Error::Room`]). A dump the kernel says it
//! changed meanwhile is asked again ([`atomos_netlink::redumped`]). A
//! refusal comes with the kernel's words (`NETLINK_EXT_ACK`) and echoes the
//! refused request's header alone (`NETLINK_CAP_ACK`).

use std::os::fd::OwnedFd;

use atomos_netlink::nftables::batch::{Refused, Room, Transaction};
use atomos_netlink::{
    Answer, Heard, Interrupted, NLM_F_ACK, NLM_F_DUMP, NetlinkDeserializable, NetlinkSerializable,
    Requests,
};
use atomos_syscall::net::netlink::{SocketAddrNetlink, Switch};
use atomos_syscall::net::sockopt;
use atomos_syscall::net::{Protocol, RecvFlags, Waiting};
use atomos_syscall_process::Errno;

/// The most bytes one datagram of an answer holds: a dump's part, as the
/// kernel fills one (`NLMSG_GOODSIZE` of a large page), or a refusal that
/// echoes its request's header alone.
const DATAGRAM: usize = 64 * 1024;

/// Why the socket could not do what it was asked.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The socket could not be made, bound or used.
    #[error("the netlink socket failed")]
    Socket(#[source] Errno),
    /// The socket's buffers could not be made to hold a transaction and
    /// its answers: beyond the system's ceilings, without `CAP_NET_ADMIN`
    /// of the machine.
    #[error("the netlink socket cannot hold the transaction")]
    Room(#[source] Errno),
    /// The kernel refused the transaction.
    #[error(transparent)]
    Refused(#[from] Refused),
    /// The kernel's answer to a dump could not be read, or ended in a
    /// refusal.
    #[error("the kernel's dump could not be read")]
    Dump(#[source] atomos_netlink::Error),
    /// The kernel refused a request, or its answer could not be read.
    #[error("the kernel refused the request, or its answer could not be read")]
    Answer(#[source] atomos_netlink::Error),
    /// The kernel changed what it dumped during every dump asked.
    #[error(transparent)]
    Interrupted(#[from] Interrupted),
    /// An answer had not come when it was read.
    #[error("the kernel's answer had not come when it was read")]
    Unanswered,
}

/// A netlink socket of the calling process's network namespace, and its
/// requests' numbers.
#[derive(Debug)]
pub struct Socket {
    socket: OwnedFd,
    requests: Requests,
}

impl Socket {
    /// A new socket of `protocol` (`atomos_syscall::net::netlink::NETFILTER`
    /// for `nf_tables`, `ROUTE` for the links), bound to a port the kernel
    /// chooses, that never waits, its refusals explained and capped.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`] where the socket cannot be made, bound or
    /// switched.
    pub fn open(protocol: Protocol) -> Result<Self, Error> {
        let socket = atomos_syscall::net::netlink::socket(protocol, Waiting::Returns)
            .map_err(Error::Socket)?;
        atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0)).map_err(Error::Socket)?;
        for switch in [
            Switch::ExtendedAcknowledgement,
            Switch::CappedAcknowledgement,
        ] {
            atomos_syscall::net::netlink::set_switch(&socket, switch, true)
                .map_err(Error::Socket)?;
        }
        Ok(Self {
            socket,
            requests: Requests::default(),
        })
    }

    /// The socket's netlink port: the table's owner as the kernel names
    /// it, where the socket declared it owned.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`] where the socket's address cannot be read.
    pub fn port(&self) -> Result<u32, Error> {
        let address = atomos_syscall::net::getsockname(&self.socket).map_err(Error::Socket)?;
        SocketAddrNetlink::try_from(address)
            .map(|address| address.port())
            .map_err(Error::Socket)
    }

    /// The socket's requests' numbers, which a batch is begun on
    /// (`atomos_netlink::nftables::batch::Batch::new`) before it is
    /// [`committed`](Self::commit) here.
    pub fn requests(&mut self) -> &mut Requests {
        &mut self.requests
    }

    /// `transaction` sent in one datagram, on buffers made to hold it and
    /// its answers, and its answer read to its end.
    ///
    /// # Errors
    ///
    /// [`Error::Room`] where the buffers cannot be made to hold it;
    /// [`Error::Refused`] for the kernel's refusal, at a change or whole;
    /// [`Error::Socket`] and [`Error::Unanswered`] for the socket's faults.
    pub fn commit(&mut self, transaction: &Transaction) -> Result<(), Error> {
        self.make_room(transaction.room())?;
        atomos_syscall::net::sendto(
            &self.socket,
            transaction.bytes(),
            &SocketAddrNetlink::new(0, 0),
        )
        .map_err(Error::Socket)?;
        let mut answer = transaction.answer();
        let mut buffer = vec![0; DATAGRAM];
        loop {
            let size = self.received(&mut buffer)?;
            if answer.read(&buffer[..size])? == Heard::Acknowledged {
                return Ok(());
            }
        }
    }

    /// `request` sent with its acknowledgement asked (`NLM_F_ACK`), and
    /// answered once the kernel acknowledges it: a change of the route
    /// family -- a link's options -- made, or refused.
    ///
    /// # Errors
    ///
    /// [`Error::Answer`] for the kernel's refusal or an answer that cannot
    /// be read; [`Error::Socket`] and [`Error::Unanswered`] for the
    /// socket's faults.
    pub fn asked<Q: NetlinkSerializable + NetlinkDeserializable>(
        &mut self,
        request: Q,
    ) -> Result<(), Error> {
        let request = self.requests.framed(request, NLM_F_ACK);
        atomos_syscall::net::sendto(&self.socket, request.bytes(), &SocketAddrNetlink::new(0, 0))
            .map_err(Error::Socket)?;
        let mut answer = request.answer();
        let mut buffer = vec![0; DATAGRAM];
        let mut heard = Heard::Continues;
        while heard != Heard::Acknowledged {
            let size = self.received(&mut buffer)?;
            heard = answer
                .read(&buffer[..size], |_: Q| {})
                .map_err(Error::Answer)?;
        }
        Ok(())
    }

    /// Every message of the dump `request` asks, asked again where the
    /// kernel changed what it dumped meanwhile.
    ///
    /// # Errors
    ///
    /// [`Error::Dump`] for an answer that cannot be read or ends in a
    /// refusal; [`Error::Interrupted`] where every dump was changed;
    /// [`Error::Socket`] and [`Error::Unanswered`] for the socket's faults.
    pub fn dumped<Q: NetlinkSerializable + Clone, T: NetlinkDeserializable>(
        &mut self,
        request: &Q,
    ) -> Result<Vec<T>, Error> {
        atomos_netlink::redumped(|| self.dumped_once(request.clone()))
    }

    /// Every message of one dump `request` asks, and the answer that read
    /// them.
    fn dumped_once<Q: NetlinkSerializable, T: NetlinkDeserializable>(
        &mut self,
        request: Q,
    ) -> Result<(Vec<T>, Answer), Error> {
        let request = self.requests.framed(request, NLM_F_DUMP);
        atomos_syscall::net::sendto(&self.socket, request.bytes(), &SocketAddrNetlink::new(0, 0))
            .map_err(Error::Socket)?;
        let mut answer = request.answer();
        let mut buffer = vec![0; DATAGRAM];
        let mut read = Vec::new();
        loop {
            let size = self.received(&mut buffer)?;
            if answer
                .read(&buffer[..size], |message| read.push(message))
                .map_err(Error::Dump)?
                == Heard::Dumped
            {
                return Ok((read, answer));
            }
        }
    }

    /// The socket's buffers made to hold `room`: kept as they are where
    /// they do, asked within the system's ceilings, forced beyond them.
    fn make_room(&self, room: Room) -> Result<(), Error> {
        let socket = &self.socket;
        widened(
            room.send,
            || sockopt::socket_send_buffer_size(socket),
            |size| sockopt::set_socket_send_buffer_size(socket, size),
            |size| sockopt::set_socket_send_buffer_size_forced(socket, size),
        )
        .and_then(|()| {
            widened(
                room.receive,
                || sockopt::socket_recv_buffer_size(socket),
                |size| sockopt::set_socket_recv_buffer_size(socket, size),
                |size| sockopt::set_socket_recv_buffer_size_forced(socket, size),
            )
        })
        .map_err(Error::Room)
    }

    /// One datagram of an answer, which the kernel queued before it is
    /// read.
    fn received(&self, buffer: &mut [u8]) -> Result<usize, Error> {
        atomos_syscall::net::recv(&self.socket, buffer, RecvFlags::empty())
            .map(|(size, _)| size)
            .map_err(unread)
    }
}

/// What a receive's `errno` says: an answer that had not come where the
/// socket would have waited (`EAGAIN`), else the socket's fault.
fn unread(errno: Errno) -> Error {
    if errno == Errno::AGAIN {
        Error::Unanswered
    } else {
        Error::Socket(errno)
    }
}

/// A buffer of `needed` bytes as the kernel keeps it: `kept` where it
/// holds them; else asked of half -- the kernel keeps twice --, within the
/// system's ceiling; else forced.
///
/// # Errors
///
/// The errno of the force refused, or of the buffer not read or not set.
fn widened(
    needed: usize,
    kept: impl Fn() -> Result<usize, Errno>,
    asked: impl Fn(usize) -> Result<(), Errno>,
    forced: impl Fn(usize) -> Result<(), Errno>,
) -> Result<(), Errno> {
    if kept()? >= needed {
        return Ok(());
    }
    let size = needed.div_ceil(2);
    asked(size)?;
    if kept()? >= needed {
        return Ok(());
    }
    forced(size)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use atomos_syscall_process::Errno;

    use super::{Error, unread, widened};

    /// Verifies: REQ-FIREWALL-231. Technique: fault-injection. Oracle: specification.
    /// Decided by: socket(7). A buffer that holds what is needed is left; one
    /// that does not is asked half -- the kernel keeps twice -- and forced only
    /// where the system's ceiling kept it short; a force refused, an ask
    /// refused or a buffer that cannot be read fails the room, the kernel's
    /// errno kept.
    #[test]
    fn a_buffer_is_widened_within_the_ceiling_and_forced_beyond_it() {
        let run = |kept: [Result<usize, Errno>; 2],
                   asked: Result<(), Errno>,
                   forced: Result<(), Errno>| {
            let reads = Cell::new(0);
            let asks = Cell::new(Vec::new());
            let result = widened(
                1000,
                || {
                    let read = kept[reads.get()];
                    reads.set(1);
                    read
                },
                |size| {
                    let mut said = asks.take();
                    said.push(("asked", size));
                    asks.set(said);
                    asked
                },
                |size| {
                    let mut said = asks.take();
                    said.push(("forced", size));
                    asks.set(said);
                    forced
                },
            );
            (result, asks.take())
        };
        assert_eq!(run([Ok(1000), Ok(0)], Ok(()), Ok(())), (Ok(()), vec![]));
        assert_eq!(
            run([Ok(10), Ok(1000)], Ok(()), Ok(())),
            (Ok(()), vec![("asked", 500)])
        );
        assert_eq!(
            run([Ok(10), Ok(400)], Ok(()), Ok(())),
            (Ok(()), vec![("asked", 500), ("forced", 500)])
        );
        assert_eq!(
            run([Ok(10), Ok(400)], Ok(()), Err(Errno::PERM)),
            (Err(Errno::PERM), vec![("asked", 500), ("forced", 500)])
        );
        assert_eq!(
            run([Ok(10), Ok(400)], Err(Errno::INVAL), Ok(())),
            (Err(Errno::INVAL), vec![("asked", 500)])
        );
        assert_eq!(
            run([Err(Errno::BADF), Ok(0)], Ok(()), Ok(())),
            (Err(Errno::BADF), vec![])
        );
        // A receive's errno: an answer not yet come, else the socket's.
        assert!(matches!(unread(Errno::AGAIN), Error::Unanswered));
        assert!(matches!(
            unread(Errno::NOBUFS),
            Error::Socket(Errno::NOBUFS)
        ));
        for error in [
            Error::Room(Errno::PERM),
            Error::Unanswered,
            Error::Dump(atomos_netlink::Error::Undecodable),
        ] {
            assert_ne!(error.to_string(), "");
        }
    }
}
