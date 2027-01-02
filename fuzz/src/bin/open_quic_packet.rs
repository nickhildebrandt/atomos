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
//!
//! Checksums: the AEAD tag that ends the payload, under the Initial keys
//! the version and the connection ID derive, which the packet protection
//! checks before it hands out what it opened, applied by `sealed` under
//! those keys, which the target derives itself: each packet is opened as
//! it came, and again read as a packet before its protection -- its header
//! and payload in the clear -- and protected, which opens as that header
//! and payload.

use std::sync::OnceLock;

use atomos_cryptography::quic::{ContactKey, HeaderKey, Keys, Side, Version};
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

/// The packet number written in `bytes`, big-endian.
fn number_of(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(0_u64, |number, byte| (number << 8) | u64::from(*byte))
}

/// `packet` opened by `keys`' remote half, protected again by the same
/// half, is `packet`; what opened is its header unprotected and its
/// plaintext.
fn round_trip(keys: &Keys, number_at: usize, packet: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut opened = packet.to_vec();
    let header_key: &HeaderKey = &keys.remote.header;
    header_key.unprotect(number_at, &mut opened).ok()?;
    let length = usize::from(opened[0] & 0x03) + 1;
    let header_end = number_at + length;
    let unprotected_header = opened[..header_end].to_vec();
    let number = number_of(&opened[number_at..header_end]);
    let (header, payload) = opened.split_at_mut(header_end);
    let plain = keys.remote.packet.open(number, header, payload).ok()?;
    let plaintext = payload[..plain].to_vec();
    let mut again = plaintext.clone();
    let tag = keys
        .remote
        .packet
        .seal(number, &unprotected_header, &mut again)
        .expect("what opened seals");
    let mut packet_again = unprotected_header.clone();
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
    Some((unprotected_header, plaintext))
}

/// `plain`, a packet before its protection -- its first byte's two low bits
/// the length of the number at `number_at`, the payload after the number
/// -- protected by `keys`' remote half as a sender does: its payload sealed
/// under its header, the tag after it, then its header masked. None where
/// the packet's number does not fit in it, or the packet is too short for
/// the sample its mask is made of.
fn sealed(keys: &Keys, number_at: usize, plain: &[u8]) -> Option<(Vec<u8>, usize)> {
    let first = *plain.first()?;
    let header_end = number_at.checked_add(usize::from(first & 0x03) + 1)?;
    let header = plain.get(..header_end)?;
    let mut payload = plain[header_end..].to_vec();
    let tag = keys
        .remote
        .packet
        .seal(number_of(&header[number_at..]), header, &mut payload)
        .ok()?;
    let mut packet = header.to_vec();
    packet.extend_from_slice(&payload);
    packet.extend_from_slice(&tag);
    keys.remote.header.protect(number_at, &mut packet).ok()?;
    Some((packet, header_end))
}

/// One run: the bytes as a datagram's first packet, as they came and as a
/// packet before its protection.
fn exercise(data: &[u8]) {
    let Some((&length, rest)) = data.split_first() else {
        return;
    };
    let length = usize::from(length).min(20).min(rest.len());
    let (destination, rest) = rest.split_at(length);
    let Some((&number_at, packet)) = rest.split_first() else {
        return;
    };
    let number_at = usize::from(number_at);
    for version in versions() {
        for side in [Side::Client, Side::Server] {
            let keys = version
                .initial_keys(destination, side)
                .expect("Initial keys");
            round_trip(&keys, number_at, packet);
            if let Some((protected, header_end)) = sealed(&keys, number_at, packet) {
                let (header, payload) = packet.split_at(header_end);
                assert_eq!(
                    round_trip(&keys, number_at, &protected),
                    Some((header.to_vec(), payload.to_vec())),
                    "a packet protected opens as its header and payload"
                );
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
