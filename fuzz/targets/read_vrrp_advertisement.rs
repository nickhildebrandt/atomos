// SPDX-License-Identifier: Apache-2.0

//! A VRRP advertisement as a member's raw socket hears it, from the IPv4
//! header on (RFC 9568, decision 0151): read or refused, never a panic;
//! what is read is written again by the member's writer and read back as
//! itself, from the same source. Anyone on a member's link sends what this
//! reads: VRRP 3 authenticates nothing.

use atomos_vrrp::packet;

/// One run: the bytes as a packet.
fn exercise(data: &[u8]) {
    if let Ok(heard) = packet::read(data) {
        let written = packet::bytes(heard.source, &heard.advertisement);
        assert_eq!(
            packet::read(&written).as_ref(),
            Ok(&heard),
            "an advertisement written again is read back as itself"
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
        eprintln!("read_vrrp_advertisement: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
