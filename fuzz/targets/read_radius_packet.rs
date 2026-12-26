// SPDX-License-Identifier: Apache-2.0

//! A RADIUS/1.1 packet as atomos-radius reads it for the RADIUS server (§7:
//! every parser boundary; decision 0390): its header, its Length held to
//! the bytes, each attribute by its Type and Length, typed where atomos
//! types it and kept apart where invalid, its EAP-Messages together. The
//! reading ends in a packet or an error. A packet read is written again
//! with its reserved fields noughts and no invalid attribute, and reads
//! back as itself, but for the invalid attributes it was received with;
//! its EAP joined is the pieces it carried.

use atomos_radius::packet::Packet;
use atomos_radius::{Error, HEADER};

/// One run: the bytes as a packet that arrived.
fn exercise(data: &[u8]) {
    let read = match Packet::read(data) {
        Ok(read) => read,
        Err(Error { at, .. }) => {
            assert!(at <= data.len(), "a fault at byte {at} of {}", data.len());
            return;
        }
    };
    let written = read.bytes();
    assert_eq!(written[1], 0, "Reserved-1 written as nought");
    assert_eq!(
        &written[8..HEADER],
        &[0; 12],
        "Reserved-2 written as noughts"
    );
    let again = Packet::read(&written).expect("a packet written reads");
    assert_eq!(again.code(), read.code());
    assert_eq!(again.token(), read.token());
    assert_eq!(again.attributes(), read.attributes());
    assert!(
        again.invalid().is_empty(),
        "no invalid attribute is written"
    );
    assert_eq!(again.bytes(), written, "and writes as it was written");
    assert_eq!(again.eap(), read.eap());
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
        eprintln!("read_radius_packet: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
