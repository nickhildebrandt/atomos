// SPDX-License-Identifier: Apache-2.0

//! What the scan service's browse reads of anyone on the link (§7: every
//! parser boundary; decision 0224): a multicast DNS message, its names
//! compressed as the sender likes. The reading ends in a message or in an
//! error, and a message read, written again, reads back as itself. What a
//! message read says is read on as the service reads it: its records joined
//! into instances of `_uscans._tcp` and `_uscan._tcp` -- their TXT pairs
//! read -- and each instance made a scanner, its UUID, name and `rs` path
//! read; whatever an instance holds, a scanner made of it has an id the
//! service names scanners by and a path of plain segments.
//!
//! Checksums: none.

use atomos_dns::name::Name;
use atomos_mdns::{browse, message};
use atomos_scand::found;

/// One run: the bytes as a datagram that arrived.
fn exercise(data: &[u8]) {
    let Ok(read) = message::read(data) else {
        return;
    };
    let written = read.bytes().expect("a message read is written");
    assert_eq!(
        message::read(&written),
        Ok(read.clone()),
        "a message read, written again, reads back as itself"
    );
    let services: Vec<Name> = [found::SECURE, found::PLAIN]
        .into_iter()
        .filter_map(|service| service.parse().ok())
        .collect();
    let instances = browse::instances(&[read], &services);
    // Every address admitted, so that the readers past the address are
    // reached whatever the message names.
    for scanner in found::scanners(&instances, &|_| true).values() {
        assert!(found::is_id(&scanner.id), "{:?}", scanner.id);
        assert!(
            scanner.resources.is_empty()
                || scanner
                    .resources
                    .split('/')
                    .all(|segment| !segment.is_empty() && segment != "." && segment != ".."),
            "{:?}",
            scanner.resources
        );
        let _ = scanner.base();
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
        eprintln!("read_mdns_message: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
