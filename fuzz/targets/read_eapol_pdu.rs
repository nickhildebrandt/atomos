// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NET-813. Technique: fuzz. Oracle: invariant.
//! An EAPOL PDU as a port's authenticator reads it from any station on its
//! link (§7: every parser boundary; decision 0433): its header, its body
//! held to its Packet Body Length, the medium's padding behind it; then,
//! where it carries EAP, the EAP packet's header held to its Length and a
//! Response/Identity's identity. The reading ends in a PDU or an error.
//!
//! A PDU read lies within the octets, its body exactly its length; written
//! again in the authenticator's version it reads back with the same kind
//! and body. An EAP packet read lies within its body, exactly its Length,
//! and an identity within the packet. The PDU is IEEE 802.1X's, the
//! authenticator's version 3, its padding ignored; the EAP packet is RFC
//! 3748's.
//!
//! Its seeds are wpa_supplicant's EAPOL-Start, a Response/Identity padded
//! to a frame's least payload, and a server's EAP-TLS start.
//!
//! Checksums: none.

use atomos_port_access::eap;
use atomos_port_access::eapol::{self, HEADER, Kind, Pdu, VERSION};

/// One run: the bytes as the payload of a frame of the PAE's `EtherType`.
fn exercise(data: &[u8]) {
    let Ok(read) = Pdu::read(data) else {
        return;
    };
    assert!(HEADER + read.body().len() <= data.len());
    assert_eq!(
        usize::from(u16::from_be_bytes([data[2], data[3]])),
        read.body().len()
    );
    let written = eapol::write(read.kind(), read.body()).expect("a body read writes");
    let again = Pdu::read(&written).expect("a PDU written reads");
    assert_eq!(again.version(), VERSION);
    assert_eq!((again.kind(), again.body()), (read.kind(), read.body()));
    if read.kind() != Kind::Eap {
        return;
    }
    let Ok(packet) = eap::Packet::read(read.body()) else {
        return;
    };
    assert!(packet.octets().len() <= read.body().len());
    assert_eq!(packet.octets(), &read.body()[..packet.octets().len()]);
    if let Some(identity) = packet.identity() {
        assert_eq!(identity.len() + eap::HEADER + 1, packet.octets().len());
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
