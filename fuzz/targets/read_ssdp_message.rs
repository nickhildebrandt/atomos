// SPDX-License-Identifier: Apache-2.0

//! An SSDP message as the reflector reads every datagram it hears (§7:
//! every parser boundary; decision 0284): an announcement, a search or a
//! search's answer (`UPnP` Device Architecture 2.0, section 1), its header
//! bounded, visible ASCII alone, each required field once. The reading
//! ends in a message or an error. The header a message read keeps -- what
//! the reflector forwards -- is the input's first bytes, within the bound,
//! and read alone is the same message; what is read of it is consistent:
//! the kind's own fields there, a `LOCATION` read names a port, a search's
//! wait within the cap, a gateway named by a type the module lists.
//!
//! Checksums: none.

use atomos_reflect::ssdp::{self, GATEWAY_TYPES, Kind, LONGEST, LONGEST_WAIT};

/// One run: the bytes as a datagram heard.
fn exercise(data: &[u8]) {
    let Ok(read) = ssdp::read(data) else {
        return;
    };
    let header = read.header();
    assert!(data.starts_with(header), "the header is the input's start");
    assert!(header.len() <= LONGEST, "within the bound");
    assert_eq!(
        ssdp::read(header),
        Ok(read.clone()),
        "the header alone reads as the same message"
    );
    match read.kind() {
        Kind::Notify => {
            assert!(read.subtype().is_some() && read.unique_name().is_some());
            assert_eq!(read.wait(), None);
        }
        Kind::Search => {
            assert_eq!(read.subtype(), None);
            assert!(read.field("ST").is_some());
            assert!(
                read.wait()
                    .is_some_and(|wait| (1..=LONGEST_WAIT).contains(&wait))
            );
        }
        Kind::Answer => {
            assert_eq!(read.subtype(), None);
            assert!(read.field("LOCATION").is_some() && read.unique_name().is_some());
        }
    }
    if let Some(location) = read.location() {
        assert_ne!(location.at.port(), 0, "a location names a port");
    }
    if read.names_a_gateway() {
        let header = String::from_utf8_lossy(header).to_ascii_lowercase();
        assert!(
            GATEWAY_TYPES.iter().any(|part| header.contains(part)),
            "a gateway is named by one of the types listed"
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
        eprintln!("read_ssdp_message: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
