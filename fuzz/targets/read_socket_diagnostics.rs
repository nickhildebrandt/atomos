// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NETLINK-4, REQ-NETLINK-10. Technique: property. Oracle: invariant.
//!
//! What every reader of the kernel's socket diagnostics reads (§7: every
//! parser boundary, decision 0312): a datagram of the answer to each dump
//! of a network namespace's sockets -- TCP, UDP and raw of both of the
//! internet's families, Unix and packet sockets --, as `atomos_netlink`
//! reads it and `atomos_netlink::diagnostics` reads each socket: the test
//! harness's proof of a port (`atomos_testkit::sockets`) and the test
//! daemon's inventory of a machine's sockets.
//!
//! What reads is sockets no more than the input holds messages for, each of
//! the family its dump asked, none of them an IPv4 socket said to take IPv6
//! alone.

use atomos_netlink::Requests;
use atomos_netlink::diagnostics::{Asked, Diagnostics, KernelSocket};

/// One run: read the input as a datagram of the answer to a socket's first
/// request, each dump in turn -- the seeds' messages answer them.
fn exercise(data: &[u8]) {
    for asked in Asked::EVERY {
        let mut answer = Requests::default().framed(asked.request(), 0).answer();
        let mut found = Vec::new();
        if answer
            .read(data, |message: Diagnostics| {
                found.extend(asked.socket(&message))
            })
            .is_err()
        {
            continue;
        }
        // Each socket is a message of at least a header and its family's
        // sixteen bytes.
        assert!(found.len() * (16 + 16) <= data.len());
        for socket in &found {
            match (asked, socket) {
                (Asked::Inet(_, transport), KernelSocket::Inet(read, socket)) => {
                    assert_eq!(transport, *read, "the transport asked");
                    if socket.local.is_ipv4() {
                        assert!(!socket.v6only, "an IPv4 socket said IPv6's alone");
                    }
                }
                (Asked::Unix, KernelSocket::Unix(_)) | (Asked::Packet, KernelSocket::Packet(_)) => {
                }
                _ => panic!("a socket of another family than asked: {socket:?}"),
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
