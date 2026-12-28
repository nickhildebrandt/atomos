// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NETLINK-4. Technique: property. Oracle: invariant.
//!
//! What atomos reads of the kernel's socket diagnostics (§7: every parser
//! boundary, decision 0312): a datagram of the answer to a dump of the
//! sockets bound to a port, as `atomos_netlink` frames it and its
//! `sock_diag` reader reads `inet_diag_msg` and `unix_diag_msg` -- each
//! socket's family, ends, state and inode, and whether it is IPv6's alone
//! -- read once by the one reader and once through the test harness's
//! `atomos_testkit::sockets::read`, by which `atomos_testkit::listening`
//! proves a test's server's port.
//!
//! What reads is sockets no more than the input holds messages for, each
//! internet socket's addresses of its own family, and the harness's
//! sockets those the one reader read, none of them an IPv4 socket said to
//! take IPv6 alone.
//!
//! Checksums: none.

use std::net::{IpAddr, Ipv4Addr};

use atomos_netlink::Requests;
use atomos_netlink::sock_diag::{
    Diagnosis, INET, InetRequest, LISTEN, NO_COOKIE, SocketId, TCP, in_state,
};
use atomos_testkit::sockets::read;

/// The size of a message's header and of `inet_diag_msg`.
const DESCRIBED: usize = 16 + 72;

/// The size of a message's header and of `unix_diag_msg`.
const UNIX_DESCRIBED: usize = 16 + 16;

/// The dump the seeds' messages answer: a socket's first request.
fn asked() -> InetRequest {
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    InetRequest {
        family: INET,
        protocol: TCP,
        extensions: 0,
        states: in_state(LISTEN),
        id: SocketId {
            source_port: 0,
            destination_port: 0,
            source_address: any,
            destination_address: any,
            interface: 0,
            cookie: NO_COOKIE,
        },
    }
}

/// One run: read the input as a datagram of the answer to a socket's first
/// request, by the one reader and by the harness.
fn exercise(data: &[u8]) {
    let mut answer = Requests::default().framed(asked(), 0).answer();
    let mut read_once = Vec::new();
    let heard = answer.read(data, |diagnosis: Diagnosis| read_once.push(diagnosis));
    if heard.is_ok() {
        let mut least = 0;
        for diagnosis in &read_once {
            match diagnosis {
                Diagnosis::Inet(socket) => {
                    least += DESCRIBED;
                    let four = socket.family == INET;
                    assert_eq!(socket.id.source_address.is_ipv4(), four);
                    assert_eq!(socket.id.destination_address.is_ipv4(), four);
                }
                Diagnosis::Unix => least += UNIX_DESCRIBED,
            }
        }
        assert!(least <= data.len(), "more sockets than the input holds");
    }
    let mut answer = Requests::default().framed(asked(), 0).answer();
    let mut found = Vec::new();
    let harness = read(&mut answer, data, &mut found);
    assert_eq!(harness.is_ok(), heard.is_ok(), "one reading, two readers");
    let inet = read_once
        .iter()
        .filter(|diagnosis| matches!(diagnosis, Diagnosis::Inet(_)))
        .count();
    if harness.is_ok() {
        assert_eq!(found.len(), inet);
    }
    for socket in &found {
        if socket.address.is_ipv4() {
            assert!(!socket.v6only, "an IPv4 socket said IPv6's alone");
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
