// SPDX-License-Identifier: Apache-2.0

//! A key wrapped to a holder as atomos reads it (§7: every parser
//! boundary; decision 0074, simpler-r29's finding 6): the one form every
//! wrap of atomos's is written in, an encapsulated key of the suite
//! MLKEM1024-P384 -- its P-384 point found on the curve -- and the key
//! sealed with its tag, refused at any other length. A wrap that reads is
//! its bytes again, opens for no holder but its own -- here a holder made
//! for the run, whose wraps a fuzzer cannot make -- and its commitment
//! holds the key it was made of alone.
//!
//! Checksums: none: the sealed key's tag is AES-256-GCM's, a code under a
//! key, no checksum, and the target opens it under the run's holder, where
//! it is refused.

use atomos_cryptography::hpke::{Commitment, PrivateKey, Wrapped, unwrap};
use atomos_secret::Key;

/// One run: the bytes read as a wrap.
fn exercise(data: &[u8]) {
    let Ok(wrapped) = Wrapped::read(data) else {
        return;
    };
    assert_eq!(&wrapped.bytes()[..], data);
    let holder =
        PrivateKey::derive(&atomos_secret::bytes(&[7; 32])).expect("the run's holder is made");
    assert!(unwrap(&holder, b"fuzz", &wrapped).is_err());
    let key = Key::new(Box::new([9; 32]));
    let commitment = Commitment::of(&key, [&data[..]]).expect("committed");
    assert!(commitment.holds(&key, [&data[..]]).expect("checked"));
    let other = Key::new(Box::new([8; 32]));
    assert!(!commitment.holds(&other, [&data[..]]).expect("checked"));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
