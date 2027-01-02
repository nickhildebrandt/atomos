// SPDX-License-Identifier: Apache-2.0

//! The kernel's packet filter as a test reads and changes it beside the
//! owner: on sockets of `nf_tables` of the test's own, in the network
//! namespace the test runs in -- shared by the owner's tests and the
//! program's (§5d rule 30).

use std::os::fd::{AsFd, OwnedFd};

use atomos_netlink::flags::DUMP;
use atomos_netlink::nftables::batch::{Batch, Refused};
use atomos_netlink::nftables::{NfTables, Table, TableFamily, TableName, Tables};
use atomos_netlink::{Heard, Payload, Readable, Requests};
use atomos_syscall::net::netlink::{NETFILTER, SocketAddrNetlink, Switch};
use atomos_syscall::net::{RecvFlags, Waiting};

/// The table `name` of the inet family.
pub(crate) fn table(name: &str) -> TableName {
    TableName {
        family: TableFamily::Inet,
        name: name.to_owned(),
    }
}

/// A socket of `nf_tables` of the test's own, as any process with the
/// privilege over the namespace has one.
pub(crate) fn socket() -> OwnedFd {
    let socket =
        atomos_syscall::net::netlink::socket(NETFILTER, Waiting::Returns).expect("a socket");
    atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0)).expect("bound");
    atomos_syscall::net::netlink::set_switch(&socket, Switch::CappedAcknowledgement, true)
        .expect("switched");
    socket
}

/// Every table of the namespace, as another socket reads it.
pub(crate) fn tables() -> Vec<Table> {
    dumped(&Tables)
        .into_iter()
        .map(|NfTables::Table(table)| table)
        .collect()
}

/// Every `T` the kernel dumps for `payload`, as another socket reads it.
#[expect(
    clippy::disallowed_methods,
    reason = "its test asks the kernel's packet filter over netlink, the crate's own family (ci/raw-datagram-senders.tsv)"
)]
pub(crate) fn dumped<T: Readable>(payload: &impl Payload) -> Vec<T> {
    let socket = socket();
    let request = Requests::default().framed(payload, DUMP);
    atomos_syscall::net::sendto(&socket, request.bytes(), &SocketAddrNetlink::new(0, 0))
        .expect("sent");
    let mut answer = request.answer();
    let mut buffer = vec![0; 64 * 1024];
    let mut read = Vec::new();
    loop {
        let (size, _) = atomos_syscall::net::recv(&socket, &mut buffer, RecvFlags::empty())
            .expect("queued before this receive");
        if answer
            .read(&buffer[..size], |item| read.push(item))
            .expect("the dump")
            == Heard::Dumped
        {
            return read;
        }
    }
}

/// The table `name` of the namespace, as another socket reads it.
pub(crate) fn held(name: &str) -> Option<Table> {
    tables().into_iter().find(|held| held.name == name)
}

/// The port of `socket`, a netlink socket.
pub(crate) fn port_of(socket: &impl AsFd) -> u32 {
    let address = atomos_syscall::net::getsockname(socket).expect("its address");
    SocketAddrNetlink::try_from(address)
        .expect("a netlink address")
        .port()
}

/// `build`'s transaction committed on `socket`, on numbers of its own.
#[expect(
    clippy::disallowed_methods,
    reason = "its test asks the kernel's packet filter over netlink, the crate's own family (ci/raw-datagram-senders.tsv)"
)]
pub(crate) fn commit_on(
    socket: &OwnedFd,
    build: impl FnOnce(&mut Batch<'_>),
) -> Result<(), Refused> {
    let mut requests = Requests::default();
    let mut batch = Batch::new(&mut requests);
    build(&mut batch);
    let transaction = batch.ended();
    atomos_syscall::net::sendto(socket, transaction.bytes(), &SocketAddrNetlink::new(0, 0))
        .expect("sent");
    let mut answer = transaction.answer();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let (size, _) = atomos_syscall::net::recv(socket, &mut buffer, RecvFlags::empty())
            .expect("queued before this receive");
        if answer.read(&buffer[..size])? == Heard::Acknowledged {
            return Ok(());
        }
    }
}
