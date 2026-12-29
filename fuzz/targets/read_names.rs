// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-HTTP-28. Technique: property. Oracle: invariant (a
//! registry's challenges, read, write a field that reads back as them).
//!
//! The short texts a pull reads: an image reference, a digest, and the
//! challenge a registry answers with when it wants a token (§7: every parser
//! boundary) -- the last as atomos-http's one reader of challenges reads it,
//! whose reading writes a field that reads back as itself. One target for
//! three, because each is a few lines of parsing and a target of its own
//! each would cost a smoke run of its own.
//!
//! The first byte says which; the rest is the text.
//!
//! Checksums: none.

use atomos_oci::challenge::Challenge;
use atomos_oci::digest::Digest;
use atomos_oci::reference::{Reference, Version};

/// One run: parse the text as what the first byte says it is.
fn exercise(data: &[u8]) {
    let Some((&which, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    match which % 3 {
        0 => {
            // A reference that parses holds a digest the digest's own parser
            // takes: it is the one place a digest reaches a URL from.
            if let Ok(Reference {
                version: Version::Digest(digest),
                ..
            }) = Reference::read(text)
            {
                assert!(Digest::read(&digest).is_ok(), "{digest:?}");
            }
        }
        1 => {
            let _ = Digest::read(text);
        }
        _ => {
            if let Ok(challenge) = Challenge::read(text) {
                let _ = challenge.token_url();
            }
            // Round trip: what reads writes a field that reads back the
            // same challenges.
            if let Ok(read) = atomos_http::challenges(text) {
                let Some(written) = atomos_http::challenge_list(&read) else {
                    panic!("challenges read and not written: {text:?}");
                };
                assert_eq!(
                    atomos_http::challenges(&written).as_ref(),
                    Ok(&read),
                    "{text:?} written as {written:?}"
                );
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
