// SPDX-License-Identifier: Apache-2.0

//! QUIC's packet protection held to RFC 9001 appendix A, as a QUIC stack
//! calls it: the client's Initial (A.2) and the server's (A.3) protected
//! byte for byte and opened again by the other side, and the Retry (A.4)
//! tagged and checked.
//!
//! Appendix A.5 is not run: it is ChaCha20-Poly1305's, a suite the link
//! never agrees, and a `ChaCha20` suite added to the layer for A.5 alone would
//! be code nothing else calls -- a departure from "Appendix A whole" the
//! coordinator accepted on 2026-12-24 (fix round 1 of block quicprovider).
//! What A.5 holds of the suite-independent derivation, its IV, its nonce
//! and its `quic ku`, are the protection module's own tests.

use atomos_cryptography::quic::{ContactKey, Side, TAG_LENGTH, Unopened, Version};
use atomos_secret::SecretBox;

fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/fixtures/rfc9001/{name}.hex",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).expect("the fixture");
    atomos_hexadecimal::decode::<Vec<u8>>(text.split_whitespace().collect::<String>()).expect("hex")
}

fn hex(text: &str) -> Vec<u8> {
    atomos_hexadecimal::decode::<Vec<u8>>(text).expect("hex")
}

/// The client's Destination Connection ID of appendix A.
const DESTINATION: &str = "8394c8f03e515708";

/// `payload` protected as packet `number` behind `header`, whose number
/// begins at `number_at`, with `side`'s Initial keys.
fn protect(side: Side, header: &[u8], number_at: usize, number: u64, payload: &[u8]) -> Vec<u8> {
    protect_under(
        &Version::quic_v1(),
        side,
        header,
        number_at,
        number,
        payload,
    )
}

/// As [`protect`], under `version`'s Initial keys.
fn protect_under(
    version: &Version,
    side: Side,
    header: &[u8],
    number_at: usize,
    number: u64,
    payload: &[u8],
) -> Vec<u8> {
    let keys = version.initial_keys(&hex(DESTINATION), side).expect("keys");
    let mut sealed = payload.to_vec();
    let tag = keys
        .local
        .packet
        .seal(number, header, &mut sealed)
        .expect("sealed");
    let mut packet = header.to_vec();
    packet.extend_from_slice(&sealed);
    packet.extend_from_slice(&tag);
    keys.local
        .header
        .protect(number_at, &mut packet)
        .expect("header protected");
    packet
}

/// `packet` opened by the other side's Initial keys: its header and payload.
fn open(
    side: Side,
    packet: &[u8],
    number_at: usize,
    number: u64,
) -> Result<(Vec<u8>, Vec<u8>), Unopened> {
    open_under(&Version::quic_v1(), side, packet, number_at, number)
}

/// As [`open`], under `version`'s Initial keys.
fn open_under(
    version: &Version,
    side: Side,
    packet: &[u8],
    number_at: usize,
    number: u64,
) -> Result<(Vec<u8>, Vec<u8>), Unopened> {
    let keys = version.initial_keys(&hex(DESTINATION), side).expect("keys");
    let mut packet = packet.to_vec();
    keys.remote.header.unprotect(number_at, &mut packet)?;
    let length = usize::from(packet[0] & 0x03) + 1;
    let (header, payload) = packet.split_at_mut(number_at + length);
    let opened = keys.remote.packet.open(number, header, payload)?;
    Ok((header.to_vec(), payload[..opened].to_vec()))
}

#[test]
fn the_client_s_initial_is_appendix_a2_s_byte_for_byte() {
    let header = hex("c300000001088394c8f03e5157080000449e00000002");
    let mut payload = fixture("client-initial-crypto");
    payload.resize(1162, 0);
    let packet = protect(Side::Client, &header, 18, 2, &payload);
    assert_eq!(packet.len(), 1200);
    assert_eq!(packet, fixture("client-initial-packet"));
    let (opened_header, opened) = open(Side::Server, &packet, 18, 2).expect("the server opens it");
    assert_eq!((opened_header, opened), (header, payload));
}

#[test]
fn the_server_s_initial_is_appendix_a3_s_byte_for_byte() {
    let header = hex("c1000000010008f067a5502a4262b50040750001");
    let payload = fixture("server-initial-payload");
    let packet = protect(Side::Server, &header, 18, 1, &payload);
    assert_eq!(packet, fixture("server-initial-packet"));
    let (opened_header, opened) = open(Side::Client, &packet, 18, 1).expect("the client opens it");
    assert_eq!((opened_header, opened), (header, payload));
}

#[test]
fn a_changed_initial_does_not_open() {
    let mut packet = fixture("client-initial-packet");
    packet[600] ^= 1;
    assert_eq!(open(Side::Server, &packet, 18, 2), Err(Unopened));
    // Its own side's keys are the other direction's: they do not open it.
    assert_eq!(
        open(Side::Client, &fixture("client-initial-packet"), 18, 2),
        Err(Unopened)
    );
}

#[test]
fn the_retry_s_tag_is_appendix_a4_s() {
    let retry = fixture("retry-packet");
    let (packet, tag) = retry.split_at(retry.len() - TAG_LENGTH);
    let version = Version::quic_v1();
    assert_eq!(
        version
            .retry_tag(&hex(DESTINATION), packet)
            .expect("tagged")[..],
        *tag
    );
    assert!(version.retry_is_valid(&hex(DESTINATION), &retry));
    let mut changed = retry.clone();
    changed[10] ^= 1;
    assert!(!version.retry_is_valid(&hex(DESTINATION), &changed));
}

/// The version of the project whose contact key is `byte` repeated.
fn project(byte: u8) -> Version {
    ContactKey::new(SecretBox::new(Box::new([byte; 32])))
        .version()
        .expect("a project's version")
}

#[test]
fn an_initial_opens_only_under_the_version_it_was_made_for() {
    // A stranger's Initial of version 1 (appendix A.2's) under a project's
    // keys; a project's Initial under version 1's and another project's.
    let a2 = fixture("client-initial-packet");
    assert_eq!(
        open_under(&project(1), Side::Server, &a2, 18, 2),
        Err(Unopened)
    );
    // Appendix A.2's header, with the project's version in it.
    let mut header = hex("c300000001088394c8f03e5157080000449e00000002");
    header[1..5].copy_from_slice(&project(1).number().to_be_bytes());
    let mut payload = fixture("client-initial-crypto");
    payload.resize(1162, 0);
    let ours = protect_under(&project(1), Side::Client, &header, 18, 2, &payload);
    let opened =
        open_under(&project(1), Side::Server, &ours, 18, 2).expect("its own project opens it");
    assert_eq!(opened, (header, payload));
    assert_eq!(
        open(Side::Server, &ours, 18, 2),
        Err(Unopened),
        "version 1's keys"
    );
    assert_eq!(
        open_under(&project(2), Side::Server, &ours, 18, 2),
        Err(Unopened),
        "another project's"
    );
}
