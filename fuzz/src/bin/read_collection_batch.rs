// SPDX-License-Identifier: Apache-2.0

//! A batch of a person's collection as every device reads it off the log
//! the server keeps (§7: every parser boundary; roadmap M22.270): CBOR's
//! deterministic form, the batch's body and its signature, the header --
//! the format's version, the collection, its reach, the batch's place, its
//! author and what its author saw -- and the entries: sealed records,
//! removals, a generation's wraps under a suite on the list, pruning
//! statements. A batch that reads is its bytes again, signed by no key but
//! its author's -- here a key made for the run, whose signature a fuzzer
//! cannot make --, and its entries, where they read, written into a batch
//! of their own read back the same.
//!
//! Checksums: none: the signature is RFC 10073's composite, which the
//! target checks against the run's key, where it is refused.

use atomos_collection::batch::{Body, Signed};
use atomos_cryptography::signature::SigningKey;
use atomos_secret::Key;

/// One run: the bytes read as a batch.
fn exercise(data: &[u8]) {
    let Ok(signed) = Signed::read(data) else {
        return;
    };
    assert_eq!(signed.bytes(), data);
    let key = SigningKey::from_seed(&Key::new(Box::new([7; 32]))).expect("the run's key is made");
    assert!(!signed.verify(&key.public()));
    let Ok(entries) = signed.entries() else {
        return;
    };
    let header = signed.header().clone();
    let body = Body {
        collection: header.collection,
        reach: header.reach,
        index: header.index,
        author: header.author,
        seen: header.seen,
        entries,
    };
    let Ok(again) = Signed::new(&body, &key) else {
        return;
    };
    let read = Signed::read(&again.bytes()).expect("a batch written reads");
    assert_eq!(read.header(), signed.header());
    assert_eq!(read.entries().expect("its entries read"), body.entries);
    assert!(read.verify(&key.public()));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
