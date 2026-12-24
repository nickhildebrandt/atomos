// SPDX-License-Identifier: Apache-2.0

//! A PPP packet as a session hands it to the client (§7: every parser
//! boundary; M21.9): its protocol field, the control packet of LCP, IPCP,
//! IPv6CP, PAP or CHAP in it, and what that carries -- configuration
//! options, a PAP request or message, a CHAP challenge. Each reading ends
//! in what it read or in a refusal; what was read is written back as it
//! was.

use atomos_pppoe::ppp::{self, chap, control, options, pap};

/// One run: the packet, the control packet in it, and what that carries;
/// and each reader on the bytes as they are.
fn exercise(data: &[u8]) {
    if let Ok(packet) = ppp::read(data) {
        assert_eq!(ppp::write(packet.protocol, packet.information), data);
        body(packet.information);
    }
    body(data);
}

/// A control packet, and its data read every way a protocol reads it.
fn body(data: &[u8]) {
    if let Ok(packet) = control::read(data) {
        let again = control::write(packet.code, packet.identifier, packet.data);
        assert_eq!(control::read(&again), Ok(packet));
        carried(packet.data);
    }
    carried(data);
}

/// The data of a control packet, as each protocol reads it.
fn carried(data: &[u8]) {
    if let Ok(read) = options::read(data) {
        let again = options::write_all(&read);
        assert_eq!(options::read(&again), Ok(read));
    }
    if let Ok(request) = pap::read(data) {
        assert_eq!(pap::read(&pap::write(request)), Ok(request));
    }
    let message = pap::message(data);
    assert!(message.len() < data.len().max(1));
    // A name longer than atomos writes is read, and not written again.
    if let Ok(exchange) = chap::read(data)
        && let Ok(name) = chap::Name::new(exchange.name)
    {
        assert_eq!(chap::read(&chap::write(exchange.value, name)), Ok(exchange));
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
        eprintln!("read_ppp_packet: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
