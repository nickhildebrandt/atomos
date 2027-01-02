// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BUILD-797. Technique: property. Oracle: invariant.
//!
//! A host's answer to Git's protocol version 2, as the build reads one when
//! it fetches one object of a repository (`atomos-git-object`; CONTRIBUTING.md
//! 7: every outermost reader is fuzzed raw): the bytes read as an
//! advertisement, as `ls-refs`'s references, and as a fetch's answer whose
//! pack of one object is read through its side band. What is checked, and
//! nothing more:
//!
//! - each reading takes the bytes or refuses them with a refusal that says
//!   itself, never a panic;
//! - an advertisement taken offers `fetch` with `filter` and `shallow`, and
//!   `ls-refs`;
//! - references taken are no more than the most, each named;
//! - what the pack's reading wrote is no more than the most it takes, and
//!   where the pack was refused as another object than the one wanted, it
//!   is that object whole: its size the size it wrote, its name Git's name
//!   of what it wrote.
//!
//! Checksums: the pack's SHA-1 trailer; the reader behind it called
//! directly, `read`, as `read_git_pack` calls it on packs whose trailer it
//! recomputes -- here the answer is read as it came, as the build reads
//! it.

use atomos_cryptography::digest::git_object_name;
use atomos_git_object::{Error, ObjectName, advertisement, answer, pack};

/// The most the pack's object may be: what the fuzzer can reach.
const MOST: u64 = 1 << 20;

/// One run.
fn exercise(data: &[u8]) {
    match advertisement::read(data) {
        Ok(capabilities) => {
            let fetch = capabilities.value("fetch").unwrap_or_default();
            assert!(
                fetch.split(' ').any(|feature| feature == "filter")
                    && fetch.split(' ').any(|feature| feature == "shallow"),
                "a fetch that filters and deepens"
            );
            assert!(capabilities.value("ls-refs").is_some(), "ls-refs offered");
        }
        Err(refused) => assert!(!refused.to_string().is_empty(), "a refusal says itself"),
    }
    match answer::references(data) {
        Ok(references) => {
            assert!(references.len() <= answer::MOST_REFERENCES, "the most");
            assert!(
                references
                    .iter()
                    .all(|reference| !reference.name.is_empty()),
                "each named"
            );
        }
        Err(refused) => assert!(!refused.to_string().is_empty(), "a refusal says itself"),
    }
    let mut written = Vec::new();
    let read = answer::packfile(data)
        .and_then(|section| pack::read(section, &ObjectName::new([0; 20]), MOST, &mut written));
    assert!(
        written.len() as u64 <= MOST,
        "no more than the most written"
    );
    match read {
        Ok(unpacked) => assert_eq!(unpacked.size, written.len() as u64, "the object whole"),
        Err(Error::Unwanted { kind, found, .. }) => {
            let mut named = format!("{kind} {}\0", written.len()).into_bytes();
            named.extend_from_slice(&written);
            assert_eq!(
                found,
                ObjectName::new(git_object_name(&named)),
                "the object whole, named as Git names it"
            );
        }
        Err(refused) => assert!(!refused.to_string().is_empty(), "a refusal says itself"),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
