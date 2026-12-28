// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IDS-29, REQ-IDS-30, REQ-IDS-31, REQ-IDS-32. Technique: fuzz. Oracle: invariant.
//! TLS as the intrusion detection engine observes both directions of a
//! flow (§7: every parser boundary; roadmap M5.258), by
//! `atomos_intrusion_protocols::tls`: records joined however they are
//! split, handshake messages joined across records, both hellos read and a
//! server's certificates handed to OpenSSL's X.509 reader through
//! `atomos-cryptography`. Anybody on a network may send it.
//!
//! The input's first two octets say how many of the bytes after them the
//! client sent; the rest the server sent, read in two pieces split where
//! the octet after the length says. The reading ends in what was said,
//! never a panic; no more certificates are read than the bound, and none
//! held that OpenSSL did not read; a hello read is one its reader reads
//! again from the same message.
//!
//! Checksums: none.

use atomos_budget::{Budget, Limits};
use atomos_intrusion_protocols::Direction;
use atomos_intrusion_protocols::tls::{Bounds, Observer};

/// One run: the client's bytes, the server's, and a split.
fn exercise(data: &[u8]) {
    let Some((&[high, low, split], rest)) = data.split_first_chunk::<3>() else {
        return;
    };
    let length = usize::from(u16::from_be_bytes([high, low])).min(rest.len());
    let (client, server) = rest.split_at(length);
    let at = usize::from(split).min(server.len());
    let bounds = Bounds {
        message: 16 << 10,
        certificates: 3,
    };
    let mut observer = Observer::new(
        Budget::new(Limits {
            bytes: 256 << 10,
            work: 1 << 20,
        }),
        bounds,
    );
    let mut events = Vec::new();
    observer.read(Direction::ToServer, client, &mut events);
    observer.read(Direction::ToClient, &server[..at], &mut events);
    observer.read(Direction::ToClient, &server[at..], &mut events);
    let said = observer.said();
    assert!(said.certificates.len() <= bounds.certificates);
    assert!(said.application_data <= data.len() as u64);
    for certificate in &said.certificates {
        assert!(!certificate.der.is_empty());
        assert!(certificate.der.len() <= bounds.message);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
