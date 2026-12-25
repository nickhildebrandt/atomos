// SPDX-License-Identifier: Apache-2.0

//! What a browse for printers reads of anyone on the link (§7: every
//! parser boundary; decision 0249): a multicast DNS answer, read by
//! `atomos-mdns`, its records joined into instances of `_ipps._tcp` and
//! `_ipp._tcp`, and each read as a printer from its TXT record. Whatever an
//! instance holds, a printer made of it has an id, a resource path of plain
//! segments, and an address the admission took, which its URI names.
//!
//! Checksums: none.

use std::str::FromStr as _;

use atomos_dns::name::Name;
use atomos_ipp::dnssd;
use atomos_mdns::{browse, message};

/// One run: the bytes as a datagram that arrived.
fn exercise(data: &[u8]) {
    let Ok(read) = message::read(data) else {
        return;
    };
    let services: Vec<Name> = [dnssd::SECURE, dnssd::PLAIN]
        .into_iter()
        .filter_map(|service| Name::from_str(service).ok())
        .collect();
    let instances = browse::instances(&[read], &services);
    // Every address taken, so that whatever an answer names is read as far
    // as a printer is made of it.
    for printer in dnssd::printers(&instances, &|_| true) {
        assert!(instances.iter().any(
            |instance| instance.addresses.contains(&printer.address.ip())
                && instance.port == printer.address.port()
        ));
        assert!(!printer.id.is_empty());
        assert!(
            printer.resource.is_empty()
                || printer
                    .resource
                    .split('/')
                    .all(|segment| !segment.is_empty() && segment != "." && segment != ".."),
            "{:?}",
            printer.resource
        );
        assert!(
            printer
                .uri()
                .starts_with(if printer.secure { "ipps://" } else { "ipp://" })
        );
        assert!(
            !matches!(printer.address.ip(), std::net::IpAddr::V6(six) if six.is_unicast_link_local())
        );
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("read_ipp_advertisement: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
