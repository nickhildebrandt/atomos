// SPDX-License-Identifier: Apache-2.0

//! Any bytes as atomos-revocation reads the machine's revocation list,
//! `atomos-revocation-list` (§7: every parser boundary; decision 0415):
//! the one file every program of the machine reads before it asks whether
//! a certificate is revoked. Whatever the bytes hold, the reading ends in a
//! list or in a refusal at a byte within them, never in a panic. A list
//! read answers the one call for chains made of the input's first bytes,
//! the same twice, and a list late at a moment is late at every later one.
//!
//! Verifies: REQ-REVOCATION-11, REQ-REVOCATION-12, REQ-REVOCATION-14. Technique: fuzz. Oracle: invariant.
//!
//! Checksums: none: the list is the fetcher's, written once Mozilla's
//! signature holds; it carries no checksum of its own.

use atomos_cryptography::tls::revocation::{Certificate, Moment};
use atomos_revocation_reader::list::List;
use atomos_revocation_reader::{Anchor, Chain, Leaf, judge};

/// One run.
fn exercise(data: &[u8]) {
    let Ok(list) = List::read(data) else {
        return;
    };
    let mut words = [[0_u8; 32]; 4];
    for (word, bytes) in words
        .iter_mut()
        .zip(data.iter().rev().collect::<Vec<_>>().chunks(32))
    {
        for (place, byte) in word.iter_mut().zip(bytes) {
            *place = **byte;
        }
    }
    let [issuer, hash, log, other] = words;
    let certificates = [
        Certificate {
            subject_key: other,
            issuer_serial: hash,
            subject_and_key: log,
        },
        Certificate {
            subject_key: issuer,
            issuer_serial: other,
            subject_and_key: issuer,
        },
    ];
    let timestamps = [(
        log,
        u64::from_le_bytes(other[..8].try_into().expect("eight bytes")),
    )];
    let chain = Chain {
        anchor: Anchor::Public,
        leaf: Leaf::new(issuer, hash, &other[..9], &timestamps),
        certificates: &certificates,
    };
    let verdict = judge(Some(&list), None, &chain);
    assert_eq!(judge(Some(&list), None, &chain), verdict);
    let now = Moment(u64::from_le_bytes(
        hash[..8].try_into().expect("eight bytes"),
    ));
    if list.late(now) {
        assert!(list.late(Moment(now.0.saturating_add(1))));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
