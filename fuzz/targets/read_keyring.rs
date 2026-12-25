// SPDX-License-Identifier: Apache-2.0

//! A key file, read and asked which of its keys may sign (§7: every parser
//! boundary; Q-083). The base image ships the keyring a build trusts, and a
//! base image is something a build fetches: whatever is in that file, reading
//! it and checking a message against it ends in a verdict, never in a panic.
//! Read as a key file atomos carries and pins, it is refused unless it holds
//! the pinned certificates alone, and a signer it verifies is a pinned key
//! or a subkey the same file read unpinned trusts as well (decision 0024,
//! amended 2026-12-24): a pin adds its primary and nothing else. Judged as a
//! pinned release's keyring is -- a key's life at its signature's moment, its
//! revocations at the check's (amended 2026-12-25) -- long after the
//! signature, it trusts no signer it did not trust at the signature's own
//! moment: a revocation since can only take one away.

use std::time::{Duration, SystemTime};

use atomos_engine::openpgp::{Keyring, verify};

/// A message the test key's subkey signed, to ask the keyring about.
const SIGNED: &[u8] =
    include_bytes!("../../crates/atomos-engine/tests/fixtures/openpgp/test-signed.txt");

/// The same, signed by the test key's primary: what a pinned key signs with.
const BY_PRIMARY: &[u8] =
    include_bytes!("../../crates/atomos-engine/tests/fixtures/openpgp/test-by-primary.txt");

/// One the certifier's subkey signed, its primary only certifying: what a
/// pinned key signs with by the subkey it bound.
const BY_BOUND_SUBKEY: &[u8] =
    include_bytes!("../../crates/atomos-engine/tests/fixtures/openpgp/test-by-bound-subkey.txt");

/// The messages a keyring is asked about.
const MESSAGES: [&[u8]; 3] = [SIGNED, BY_PRIMARY, BY_BOUND_SUBKEY];

/// One run: the key file, then the messages checked against it -- which is
/// what makes every binding and self-signature in it be checked -- and again
/// read as a pinned key file (Q-283), by each of its pins and by all of them,
/// which a pinned key's revocation of itself is checked by; then the pinned
/// file as a pinned release's keyring, ten years on.
fn exercise(data: &[u8]) {
    let mut keyring = Keyring::default();
    if keyring.read(data).is_err() {
        return;
    }
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_767_226_500);
    let later = now + Duration::from_hours(10 * 365 * 24);
    let unpinned: Vec<Vec<String>> = MESSAGES
        .iter()
        .map(|message| {
            verify(&keyring, message, now).map_or_else(|_| Vec::new(), |verified| verified.signers)
        })
        .collect();
    let pins = keyring.pins();
    let all: Vec<&str> = pins.iter().map(String::as_str).collect();
    let mut each: Vec<Vec<&str>> = all.iter().map(|&pin| vec![pin]).collect();
    each.push(all.clone());
    for named in each {
        let Ok(pinned) = Keyring::pinned(data, &named) else {
            continue;
        };
        // Taken only as exactly the pinned certificates: one per pin named,
        // the file holding no other.
        assert_eq!(
            pinned.pins().len(),
            named.len(),
            "a pinned key file with another certificate"
        );
        assert_eq!(
            pins.len(),
            named.len(),
            "a pinned key file with another certificate"
        );
        let fingerprints = pinned.fingerprints();
        for (message, trusted) in MESSAGES.iter().zip(&unpinned) {
            if let Ok(verified) = verify(&pinned, message, now) {
                assert!(
                    verified
                        .signers
                        .iter()
                        .all(|signer| fingerprints.contains(signer) || trusted.contains(signer)),
                    "a signer {:?} that is neither a pinned key {fingerprints:?} nor one the file \
                     trusts unpinned {trusted:?}",
                    verified.signers
                );
            }
        }
        let judged = pinned.clone().when_signed();
        for message in MESSAGES {
            let Ok(verified) = verify(&judged, message, later) else {
                continue;
            };
            for (signer, &moment) in verified.signers.iter().zip(&verified.moments) {
                let then = SystemTime::UNIX_EPOCH + Duration::from_secs(moment);
                let trusted_then =
                    verify(&pinned, message, then).map_or_else(|_| Vec::new(), |held| held.signers);
                assert!(
                    trusted_then.contains(signer),
                    "a signer {signer} trusted ten years on, not at its signature's moment                      {moment}: {trusted_then:?}"
                );
            }
        }
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_keyring: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
