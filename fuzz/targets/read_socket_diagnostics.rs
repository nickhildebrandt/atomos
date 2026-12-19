// SPDX-License-Identifier: Apache-2.0

//! What the test harness reads of the kernel's socket diagnostics (§7: every
//! parser boundary): a part of a dump of the sockets bound to a port, as
//! netlink messages -- each socket's family, address, port and inode, and
//! whether it is IPv6's alone -- by which `atomos_testkit::listening` proves
//! a test's server's port.
//!
//! What reads is a socket of IPv4 or IPv6 whose every byte came from the
//! input; a part that ends the dump ends it with nothing after it read.

use atomos_testkit::sockets::read;

/// The sequence the seeds' messages carry: their dump's.
const SEQUENCE: u32 = 1;

/// One run: read the input as a part of the dump's answer.
fn exercise(data: &[u8]) {
    let mut found = Vec::new();
    if read(data, SEQUENCE, &mut found).is_ok() {
        // Each socket is a message of at least a header and its 72 bytes.
        assert!(found.len() * (16 + 72) <= data.len());
        for socket in &found {
            assert!(socket.inode <= u64::from(u32::MAX));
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
