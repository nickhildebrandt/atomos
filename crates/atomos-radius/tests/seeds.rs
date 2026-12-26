// SPDX-License-Identifier: Apache-2.0

//! The seeds of the fuzz targets `read_radius_packet` and
//! `read_radius_stream`, each written by the crate's own writer, and held
//! to what is written now; `ATOMOS_BLESS=1 cargo test -p atomos-radius
//! --test seeds` writes them again. Each is read as what it is, so that a
//! run starts deep in the reader: a request of every typed attribute, a
//! challenge carrying EAP in pieces, an answer with Proxy-State; a stream
//! of three packets back to back, its first byte the size of the pieces
//! the target hands it in.

mod common;

use std::net::Ipv4Addr;
use std::path::Path;

use atomos_radius::attribute::{Attribute, ErrorCause, Text};
use atomos_radius::packet::{self, Code, Packet, Token};

use common::octets;

/// `seeds` are the files of `target`'s corpus, or with `ATOMOS_BLESS=1`
/// become them.
fn kept(target: &str, seeds: &[(&str, Vec<u8>)]) {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target);
    let blessing = atomos_testkit::golden::Mode::asked().blesses();
    for (file, bytes) in seeds {
        let path = directory.join(file);
        if blessing {
            std::fs::create_dir_all(&directory).expect("the corpus made");
            std::fs::write(&path, bytes).expect("the seed written");
        }
        let kept = std::fs::read(&path).expect("the seed, which ATOMOS_BLESS=1 writes");
        assert!(
            &kept == bytes,
            "{} is other than the writer writes; ATOMOS_BLESS=1 writes it again",
            path.display()
        );
    }
}

/// An authenticator's Access-Request of an 802.1X port (RFC 3580 section
/// 3), its supplicant's EAP-Response/Identity carried.
fn request() -> Packet {
    let mut attributes = vec![
        Attribute::UserName(octets(b"host/laptop.example.test")),
        Attribute::NasIpAddress(Ipv4Addr::new(192, 0, 2, 10)),
        Attribute::NasPort(3),
        Attribute::ServiceType(2),
        Attribute::FramedMtu(1400),
        Attribute::CalledStationId(octets(b"00-00-5E-00-53-01")),
        Attribute::CallingStationId(octets(b"00-00-5E-00-53-02")),
        Attribute::NasIdentifier(octets(b"switch-1")),
        Attribute::NasPortType(15),
        Attribute::NasPortId(Text::new("lan3".to_owned()).expect("text")),
        Attribute::ProxyState(octets(&[7, 7])),
    ];
    attributes.extend(packet::eap_messages(
        b"\x02\x01\x00\x1dhost/laptop.example.test",
    ));
    Packet::new(Code::AccessRequest, Token([0, 0, 0, 1]), attributes).expect("a request")
}

/// Verifies: decision 0390 (the packet reader's fuzz seeds are packets
/// the codec writes: a request, a challenge of three EAP-Messages, a
/// Protocol-Error). Technique: golden files.
#[test]
fn the_packet_reader_s_seeds_are_written_as_they_are_read() {
    let request = request();
    let challenge = request
        .answer(Code::AccessChallenge, {
            let mut attributes = vec![Attribute::State(octets(&[1, 2, 3, 4]))];
            attributes.extend(packet::eap_messages(&[0x0d; 600]));
            attributes
        })
        .expect("a challenge");
    let refused = request
        .answer(
            Code::ProtocolError,
            vec![Attribute::ErrorCause(ErrorCause::UNSUPPORTED_EXTENSION)],
        )
        .expect("a refusal");
    for seed in [&request, &challenge, &refused] {
        assert_eq!(Packet::read(&seed.bytes()).as_ref(), Ok(seed));
    }
    kept(
        "read_radius_packet",
        &[
            ("access-request.bin", request.bytes()),
            ("access-challenge.bin", challenge.bytes()),
            ("protocol-error.bin", refused.bytes()),
        ],
    );
}

/// Verifies: decision 0390 (the stream reader's fuzz seed is three
/// packets back to back after its piece size). Technique: golden file.
#[test]
fn the_stream_reader_s_seed_is_three_packets_back_to_back() {
    let request = request();
    let status =
        Packet::new(Code::StatusServer, Token([0, 0, 0, 2]), Vec::new()).expect("a Status-Server");
    let accept = status
        .answer(Code::AccessAccept, Vec::new())
        .expect("an Access-Accept");
    let mut stream = vec![7];
    for packet in [&status, &request, &accept] {
        stream.extend(packet.bytes());
    }
    kept("read_radius_stream", &[("three-packets.bin", stream)]);
}
