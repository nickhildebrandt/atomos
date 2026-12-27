// SPDX-License-Identifier: Apache-2.0

//! What a DNS server answers `atomos-dyndns`: the zone's primary, which
//! somebody else runs, over a network anybody between can write to (§7:
//! every parser boundary).
//!
//! The first byte chooses the question it answers -- the SOA the zone is
//! found by, or the update, whose answer is believed only where it is signed
//! -- and the rest is the answer. The update is the one the program sends,
//! signed with a fixed key at a fixed time, so a seed signed over it reaches
//! the signature's check and the clock's.
//!
//! Checksums: none.

use std::net::Ipv4Addr;

use atomos_dyndns::{tsig, update};

/// When the update was signed, and the answer checked.
const NOW: u64 = 1_760_000_000;

/// The key's secret, the seeds signed with it.
const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

/// One run: read the answer as the program reads it.
fn exercise(data: &[u8]) {
    let Some((&which, answer)) = data.split_first() else {
        return;
    };
    if which % 2 == 0 {
        // The zone is read from a message `atomos-dns`'s one reader took.
        if let Ok(read) = atomos_dns::message::read(answer) {
            let _ = update::zone_in(&read, "office.example.com");
        }
        return;
    }
    let Ok(key) = tsig::Key::new(
        "office-update.example.net",
        &atomos_secret::bytes(SECRET),
    ) else {
        return;
    };
    let Ok(message) = update::message(
        0x4242,
        "example.com",
        "office.example.com",
        Ipv4Addr::new(203, 0, 113, 7),
    ) else {
        return;
    };
    let Ok((_, mac)) = tsig::sign(&message, &key, NOW) else {
        return;
    };
    if tsig::verify(answer, &key, &mac, NOW).is_ok() {
        // Believed, so a message: its code is read as `update::send` reads it.
        let read = atomos_dns::message::read(answer).expect("a message believed is one");
        let _ = read.flags.rcode();
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
