// SPDX-License-Identifier: Apache-2.0

//! Any bytes as atomos-revocation reads one of Mozilla's CRLite filters in
//! encoding 3 (§7: every parser boundary; decision 0415): what the machine's
//! list holds of Mozilla's, which the fetcher takes from a router or from
//! Mozilla after its content signature holds. Whatever the bytes hold, the
//! reading ends in a filter or in a refusal at a byte within them, never in
//! a panic, and no count reserves more than the bytes could hold. A filter
//! read is asked keys made of the input's first bytes at moments inside and
//! outside what it may cover, and answers each the same alone as within a
//! list written of it.
//!
//! Verifies: REQ-REVOCATION-8, REQ-REVOCATION-12. Technique: fuzz. Oracle: invariant, relation.
//!
//! Checksums: none: the filter's own SHA-256 is the fetcher's, checked
//! before the list is written.

use atomos_cryptography::tls::revocation::Moment;
use atomos_revocation_reader::Leaf;
use atomos_revocation_reader::crlite::Filter;
use atomos_revocation_reader::list::{self, Contents, List};

/// One run.
fn exercise(data: &[u8]) {
    let Ok(filter) = Filter::read(data) else {
        return;
    };
    let mut words = [[0_u8; 32]; 3];
    for (word, bytes) in words.iter_mut().zip(data.chunks(32)) {
        word[..bytes.len()].copy_from_slice(bytes);
    }
    let [issuer, hash, log] = words;
    let written = list::write(&Contents {
        crlite_moment: Moment(1),
        onecrl_moment: Moment(1),
        issuer_serial: Vec::new(),
        subject_and_key: Vec::new(),
        filters: vec![data],
    })
    .expect("a filter read is written into a list");
    let list = List::read(written).expect("a list written reads");
    for moment in [0, 1, u64::MAX / 2, u64::MAX] {
        let timestamps = [(log, moment), (issuer, moment)];
        let leaf = Leaf::new(issuer, hash, &data[..data.len().min(20)], &timestamps);
        let alone = filter.status(&leaf).expect("bytes in memory read");
        assert_eq!(
            list.crlite(&leaf).expect("bytes in memory read"),
            Some(alone)
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
