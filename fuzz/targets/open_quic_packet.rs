// SPDX-License-Identifier: Apache-2.0

//! A QUIC packet as the link's packet protection opens it (§7: every parser
//! boundary; roadmap M4.189): the header protection taken off at
//! the packet number's place, the number's length read from the first byte
//! unmasked, and the payload opened -- under the Initial keys of version 1
//! and of a project's version, for a Destination Connection ID the input
//! names. What opens is protected again, and is the same packet: the layer
//! takes nothing off that it does not put back.
//!
//! The input: its first byte the connection ID's length (at most 20), the
//! ID, a byte for where the packet number begins, and the packet.

use std::sync::OnceLock;

use atomos_cryptography::quic::{ContactKey, Keys, Side, Version};
use atomos_secret::SecretBox;

/// The two versions a packet is opened under: QUIC version 1's, and a
/// project's of a fixed contact key.
fn versions() -> &'static [Version; 2] {
    static VERSIONS: OnceLock<[Version; 2]> = OnceLock::new();
    VERSIONS.get_or_init(|| {
        let project = ContactKey::new(SecretBox::new(Box::new([0x5a; 32])))
            .version()
            .expect("the project's version");
        [Version::quic_v1(), project]
    })
}

/// `packet` opened by `keys`' remote half, protected again by the same
/// half, is `packet`.
fn round_trip(keys: &Keys, number_at: usize, packet: &[u8]) {
    let mut opened = packet.to_vec();
    if keys
        .remote
        .header
        .unprotect(number_at, &mut opened)
        .is_err()
    {
        return;
    }
    let length = usize::from(opened[0] & 0x03) + 1;
    let header_end = number_at + length;
    let unprotected_header = opened[..header_end].to_vec();
    let mut number = 0_u64;
    for byte in &opened[number_at..header_end] {
        number = (number << 8) | u64::from(*byte);
    }
    let (header, payload) = opened.split_at_mut(header_end);
    let Ok(plain) = keys.remote.packet.open(number, header, payload) else {
        return;
    };
    let mut again = payload[..plain].to_vec();
    let tag = keys
        .remote
        .packet
        .seal(number, &unprotected_header, &mut again)
        .expect("what opened seals");
    let mut packet_again = unprotected_header;
    packet_again.extend_from_slice(&again);
    packet_again.extend_from_slice(&tag);
    keys.remote
        .header
        .protect(number_at, &mut packet_again)
        .expect("what was unprotected protects");
    assert_eq!(
        packet_again, packet,
        "opened and protected again, the same packet"
    );
}

/// One run: the bytes as a datagram's first packet.
fn exercise(data: &[u8]) {
    let Some((&length, rest)) = data.split_first() else {
        return;
    };
    let length = usize::from(length).min(20).min(rest.len());
    let (destination, rest) = rest.split_at(length);
    let Some((&number_at, packet)) = rest.split_first() else {
        return;
    };
    for version in versions() {
        for side in [Side::Client, Side::Server] {
            let keys = version
                .initial_keys(destination, side)
                .expect("Initial keys");
            round_trip(&keys, usize::from(number_at), packet);
        }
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
        eprintln!("open_quic_packet: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
