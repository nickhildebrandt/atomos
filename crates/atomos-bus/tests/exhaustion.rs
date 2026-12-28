// SPDX-License-Identifier: Apache-2.0

//! The bus out of descriptors, held to go on: a connection whose process
//! descriptor cannot be had is refused alone, the listening socket rests
//! while the bus has none to accept with, and accepting starts again once
//! a connection leaves -- where `dbus-broker`'s CVE-2026-16730 ended the
//! bus.
//!
//! A test binary of its own: the limit of descriptors is the process's,
//! and no other test may run beside it while it is lowered.

mod common;

use std::io::{Read as _, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd};

use atomos_cryptography::tls::Uninterrupted;
use atomos_dbus::authentication::GREETING;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};

use common::bus::{PATIENCE, socket, started};

/// The lowest descriptor number free with every number below it in use:
/// the gaps below the highest open one filled with copies, kept in
/// `fillers`, so that the next descriptors are numbered from it on.
fn first_free(fillers: &mut Vec<OwnedFd>) -> u64 {
    let highest = std::fs::read_dir("/proc/self/fd")
        .expect("the descriptors")
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u64>().ok())
        .max()
        .expect("some");
    loop {
        let copy = atomos_syscall::io::dup(std::io::stdin()).expect("a copy");
        let number = u64::try_from(copy.as_raw_fd()).expect("positive");
        if number >= highest {
            // The listing's own descriptor was the highest; this one is
            // past every gap.
            return number;
        }
        fillers.push(copy);
    }
}

/// The process's descriptors limited to numbers below `to`, at most
/// `maximum`.
fn limit(to: u64, maximum: Option<u64>) {
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(to),
            maximum,
        },
    )
    .expect("limited");
}

/// Verifies: REQ-PERM-114. Technique: fault-injection. Oracle: observation (the client's
/// socket closed by the bus, read at the client's end).
#[test]
fn the_bus_out_of_descriptors_refuses_one_connection_and_goes_on() {
    let before = getrlimit(Resource::Nofile).expect("the limit");
    let bus = started();
    let mut first = bus.connect();
    let mut fillers = Vec::new();
    let free = first_free(&mut fillers);
    // Room for a client's socket and the bus's end of it, and not for the
    // process descriptor the bus asks of it: refused, and closed.
    limit(free + 2, before.maximum);
    let mut refused = Uninterrupted::new(socket(&bus), PATIENCE);
    let mut said = Vec::new();
    refused.read_to_end(&mut said).expect("closed by the bus");
    assert_eq!(said, b"");
    drop(refused);
    // Room for a client's socket alone: the bus cannot accept, and waits.
    limit(free + 1, before.maximum);
    let mut waiting = Uninterrupted::new(socket(&bus), PATIENCE);
    assert!(first.name_owner(":1.1", PATIENCE).expect("asked").is_some());
    // Room again -- the socket, the bus's end, the process descriptor, and
    // the one file at a time judging the process reads under /proc -- and
    // no connection gone to say so: the bus tries again on its own, and
    // accepts once more.
    limit(free + 4, before.maximum);
    waiting.write_all(GREETING).expect("greeted");
    let mut answer = [0_u8; 6];
    waiting.read_exact(&mut answer).expect("answered");
    assert_eq!(&answer, b"DATA\r\n");
    setrlimit(Resource::Nofile, before).expect("restored");
    drop(fillers);
    drop(waiting);
    drop(first);
    let mut last = bus.connect();
    assert!(last.name_owner(":1.1", PATIENCE).expect("asked").is_none());
}
