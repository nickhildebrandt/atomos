// SPDX-License-Identifier: Apache-2.0

//! What the scan service's browse reads of anyone on the link (§7: every
//! parser boundary; decision 0224): a multicast DNS message, its names
//! compressed as the sender likes. The reading ends in a message or in an
//! error, and a message read, written again, reads back as itself. What a
//! message read says is read on as the service reads it: its records joined
//! into instances of `_uscans._tcp` and `_uscan._tcp` -- their TXT pairs
//! read -- and each instance made a scanner, its UUID, name and `rs` path
//! read; whatever an instance holds, a scanner made of it has an id the
//! service names scanners by and a path of plain segments. The same bytes,
//! as a datagram the capture cut where they end, are refused where they
//! read whole, as more of it followed the message; and
//! judged as multicast DNS a machine sent on a link, they conform only where
//! they read as a message whose every name lies within the link's zones.
//!
//! Checksums: none.

use std::net::Ipv4Addr;

use atomos_dns::name::Name;
use atomos_mdns::link::{Datagram, Link, Way, conforming};
use atomos_mdns::{browse, message};
use atomos_scand::found;

/// One run: the bytes as a datagram that arrived.
fn exercise(data: &[u8]) {
    judged(data);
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

/// The bytes as a datagram cut where they end, and as one sent to the
/// group: a cut reading reads a prefix of what a whole one reads, and what
/// conforms reads whole with every name within the link's zones.
fn judged(data: &[u8]) {
    let whole = message::read(data);
    if whole.is_ok() {
        assert_eq!(
            message::read_cut(data),
            Err(message::Malformed::Wire(atomos_dns::Error::new(
                data.len(),
                atomos_dns::Fault::TrailingBytes
            ))),
            "a whole message, cut where it ends, is refused for what followed it"
        );
    }
    let link = Link {
        own: &[Ipv4Addr::new(192, 168, 1, 1)],
        networks: &[(Ipv4Addr::new(192, 168, 1, 1), 24)],
    };
    let datagram = Datagram {
        bytes: data,
        whole: true,
        way: Way::Group { from: 5353 },
    };
    if let Ok(message) = conforming(&datagram, &link) {
        assert_eq!(whole.as_ref(), Ok(&message), "what conforms reads whole");
        assert!(
            message
                .questions
                .iter()
                .map(|question| &question.name)
                .chain(
                    message
                        .answers
                        .iter()
                        .chain(&message.authorities)
                        .chain(&message.additionals)
                        .map(|record| &record.name)
                )
                .all(|name| link.holds(name)),
            "every name within the link's zones"
        );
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
