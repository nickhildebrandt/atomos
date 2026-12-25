// SPDX-License-Identifier: Apache-2.0

//! What arrives on a dialled line's card (§7: every parser boundary; M0.17,
//! M21.9): an Ethernet frame, and in it a PPPoE discovery packet and its
//! tags or a session packet and the PPP packet it carries -- from the
//! provider's access concentrator, or from anybody on the segment. Each
//! reading ends in what it read or in a refusal, and what it read is
//! written back as it was.
//!
//! Checksums: none.

use atomos_pppoe::{discovery, ethernet, session};

/// One run: the frame, then the packet in it; and each reader on the bytes
/// as they are.
fn exercise(data: &[u8]) {
    if let Ok(frame) = ethernet::read(data) {
        let written = ethernet::write(
            frame.destination,
            frame.source,
            frame.ethertype,
            frame.payload,
        );
        assert_eq!(written, data, "a frame is written back as it was read");
        if let Ok(packet) = discovery::read(frame.payload) {
            let again = discovery::write(packet.code, packet.session, &packet.tags);
            let reread = discovery::read(&again).expect("a packet written is read");
            assert_eq!(
                reread, packet,
                "a discovery packet is written back as it was read"
            );
        }
        if let Ok(packet) = session::read(frame.payload) {
            let again = session::write(packet.session, packet.ppp);
            assert_eq!(session::read(&again), Ok(packet));
        }
    }
    let _ = discovery::read(data);
    let _ = session::read(data);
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
        eprintln!("read_pppoe_frame: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
