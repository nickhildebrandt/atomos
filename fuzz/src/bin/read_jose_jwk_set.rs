// SPDX-License-Identifier: Apache-2.0

//! A JWK Set and a JSON Web Key as `atomos_cryptography::jose` reads them
//! (RFC 7517; §7: every parser boundary; decision 0280 section 3): any
//! bytes are read or refused, never a panic; a set read is written again
//! and reads as the same keys, none left aside; no two of its keys share
//! a `kid`; and a key read alone is written again as itself, its
//! thumbprint unchanged.
//!
//! Verifies: REQ-CRYPTO-261. Technique: fuzz. Oracle: invariant, relation.
//!
//! Checksums: none.

use atomos_cryptography::jose::{Jwk, JwkSet};

/// One run.
fn exercise(data: &[u8]) {
    if let Ok(set) = JwkSet::read(data) {
        let again = JwkSet::read(&set.write()).expect("a set written reads back");
        assert_eq!(again.keys(), set.keys());
        assert_eq!(again.ignored(), 0);
        for key in set.keys() {
            if let Some(id) = &key.id {
                assert_eq!(set.find(id), Some(&key.key));
            }
        }
    }
    if let Ok(key) = Jwk::read(data) {
        let written = atomos_json::to_vec(&key).expect("JSON");
        let again = Jwk::read(&written).expect("a key written reads back");
        assert_eq!(again.thumbprint(), key.thumbprint());
        assert_eq!(again, key);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
