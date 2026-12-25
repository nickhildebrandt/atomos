// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NETLINK-4. Technique: property. Oracle: invariant.
//!
//! What the test harness reads of the kernel's socket diagnostics (§7: every
//! parser boundary, decision 0312): a datagram of the answer to a dump of
//! the sockets bound to a port, as `atomos_netlink` reads it and
//! `netlink-packet-sock-diag` reads `inet_diag_msg` -- each socket's family,
//! address, port and inode, and whether it is IPv6's alone -- by which
//! `atomos_testkit::listening` proves a test's server's port.
//!
//! What reads is sockets no more than the input holds messages for, none of
//! them an IPv4 socket said to take IPv6 alone.
//!
//! Checksums: none.

use atomos_netlink::Requests;
use atomos_testkit::sockets::read;
use netlink_packet_sock_diag::SockDiagMessage;
use netlink_packet_sock_diag::inet::{ExtensionFlags, InetRequest, SocketId, StateFlags};

/// One run: read the input as a datagram of the answer to a socket's first
/// request -- a dump, which the seeds' messages answer.
fn exercise(data: &[u8]) {
    let asked = InetRequest {
        family: netlink_packet_sock_diag::AF_INET,
        protocol: netlink_packet_sock_diag::IPPROTO_TCP,
        extensions: ExtensionFlags::empty(),
        states: StateFlags::LISTEN,
        socket_id: SocketId::new_v4(),
    };
    let mut answer = Requests::default()
        .framed(SockDiagMessage::InetRequest(asked), 0)
        .answer();
    let mut found = Vec::new();
    if read(&mut answer, data, &mut found).is_ok() {
        // Each socket is a message of at least a header and its 72 bytes.
        assert!(found.len() * (16 + 72) <= data.len());
        for socket in &found {
            if socket.address.is_ipv4() {
                assert!(!socket.v6only, "an IPv4 socket said IPv6's alone");
            }
        }
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_socket_diagnostics: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
