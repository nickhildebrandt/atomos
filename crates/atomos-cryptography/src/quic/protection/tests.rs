// SPDX-License-Identifier: Apache-2.0

//! The packet protection's own parts: RFC 9001 appendix A.5's IV, nonce and
//! key update, which hold for every suite of SHA-256; its refusals.

use atomos_secret::Bytes;

use super::{Suite, TAG_LENGTH, TrafficSecret, Unopened, first_byte_bits};

fn hex(text: &str) -> Vec<u8> {
    atomos_hexadecimal::decode::<Vec<u8>>(text).expect("hex")
}

/// RFC 9001 appendix A.5's application write secret.
fn appendix_a5() -> TrafficSecret {
    let secret = hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
    TrafficSecret::new(Suite::Aes128GcmSha256, Bytes::from(secret)).expect("a secret")
}

#[test]
fn the_nonce_and_the_next_secret_are_appendix_a5_s() {
    let secret = appendix_a5();
    let key = secret.packet_key().expect("a key");
    assert_eq!(
        key.nonce(654_360_564).to_vec(),
        hex("e0459b3474bdd0e46d417eb0")
    );
    assert_eq!(
        key.nonce(0).to_vec(),
        hex("e0459b3474bdd0e44a41c144"),
        "the IV itself"
    );
    let next = secret.next().expect("updated");
    assert_eq!(
        next.secret.expose_secret().to_vec(),
        hex("1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9")
    );
    assert_eq!(key.suite(), Suite::Aes128GcmSha256);
}

#[test]
fn a_secret_not_its_hash_s_length_is_refused() {
    let short = Bytes::from(vec![1; 32]);
    assert!(TrafficSecret::new(Suite::Aes256GcmSha384, short).is_err());
    assert!(TrafficSecret::new(Suite::Aes256GcmSha384, Bytes::from(vec![1; 48])).is_ok());
}

#[test]
fn a_sealed_payload_opens_once_and_a_changed_one_never() {
    let secret =
        TrafficSecret::new(Suite::Aes256GcmSha384, Bytes::from(vec![3; 48])).expect("a secret");
    let key = secret.packet_key().expect("a key");
    let header = b"header";
    let mut packet = b"the payload".to_vec();
    let tag = key.seal(7, header, &mut packet).expect("sealed");
    assert_ne!(packet, b"the payload");
    packet.extend_from_slice(&tag);
    let mut opened = packet.clone();
    assert_eq!(key.open(7, header, &mut opened), Ok(11));
    assert_eq!(&opened[..11], b"the payload");
    for (number, header, flip) in [
        (8, &header[..], None),
        (7, &b"other!"[..], None),
        (7, &header[..], Some(0)),
    ] {
        let mut changed = packet.clone();
        if let Some(at) = flip {
            changed[at] ^= 1;
        }
        assert_eq!(key.open(number, header, &mut changed), Err(Unopened));
    }
    assert_eq!(
        key.open(7, header, &mut [0; TAG_LENGTH - 1]),
        Err(Unopened),
        "shorter than a tag"
    );
    assert_eq!(Suite::Aes256GcmSha384.confidentiality_limit(), 1 << 23);
    assert_eq!(Suite::Aes128GcmSha256.integrity_limit(), 1 << 52);
}

#[test]
fn a_header_too_short_for_its_sample_is_refused_and_a_whole_one_round_trips() {
    let protection = appendix_a5().protection().expect("keys");
    let header = &protection.header;
    assert_eq!(header.sample_length(), 16);
    assert_eq!(
        header.protect(1, &mut [0x40; 20]),
        Err(Unopened),
        "a sample cut short"
    );
    assert_eq!(header.unprotect(1, &mut []), Err(Unopened), "no first byte");
    assert_eq!(
        header.unprotect(0, &mut [0x43; 40]),
        Err(Unopened),
        "a number on the first byte"
    );
    assert_eq!(header.protect(0, &mut [0x43; 40]), Err(Unopened));
    assert_eq!(header.protect(usize::MAX, &mut [0x40; 30]), Err(Unopened));
    for first in [0x43, 0xc3] {
        let mut packet = [first; 40];
        packet[1..5].copy_from_slice(&[1, 2, 3, 4]);
        let original = packet;
        header.protect(1, &mut packet).expect("protected");
        assert_ne!(packet, original);
        assert_eq!(
            packet[0] & !first_byte_bits(first),
            first & !first_byte_bits(first),
            "the form bits stay"
        );
        header.unprotect(1, &mut packet).expect("unprotected");
        assert_eq!(packet, original);
    }
    let printed = format!("{protection:?} {:?}", appendix_a5());
    assert!(
        printed.contains("PacketKey")
            && printed.contains("HeaderKey")
            && printed.contains("TrafficSecret")
    );
    assert!(
        !printed.contains("9a") && !printed.contains("[154"),
        "{printed}"
    );
}

#[test]
fn the_suites_say_their_words() {
    assert_eq!(Suite::Aes128GcmSha256.word(), "AES-128-GCM with SHA-256");
    assert_eq!(Suite::Aes256GcmSha384.word(), "AES-256-GCM with SHA-384");
}
