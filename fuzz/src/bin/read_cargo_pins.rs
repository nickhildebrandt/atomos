// SPDX-License-Identifier: Apache-2.0

//! Cargo's `Cargo.lock` as atomos-ecosystem reads and pins it (§7: every
//! parser boundary; decision 0326 point 21): a project's lock, which atomos
//! reads before it fetches anything for the project's command. Whatever is
//! read is pinned or refused: every download a crate of crates.io's, at its
//! address there, by a SHA-256; every refusal an entry of the lock, said
//! with no control character.
//!
//! The lock comes from whoever writes the project's lock: the project's
//! authors, and every crate's publisher whose name and version the lock
//! repeats; for the workspace's, whoever commits to atomos. Its seeds are
//! the parity project's lock, which the oracle test builds with Cargo
//! without a network, a lock of every kind of entry Cargo writes, refused
//! ones among them, the workspace's own lock cut short, which the image
//! programs' build pins the same way, and one with a crate from a git
//! repository.
//!
//! Verifies: REQ-ECOSYSTEM-9, REQ-ECOSYSTEM-10. Technique: fuzz. Oracle:
//! invariant.
//!
//! Checksums: none: a checksum the lock holds pins a crate it names, and
//! no hash is taken over the lock itself.

use atomos_ecosystem::Integrity;
use atomos_ecosystem::cargo::Lock;

/// Where crates.io serves every `.crate`, as the engine names it.
const CRATES: &str = "https://static.crates.io/crates";

/// One run.
fn exercise(data: &[u8]) {
    let Ok(lock) = Lock::read(data) else {
        return;
    };
    match lock.pins(CRATES) {
        Ok(pins) => {
            for pinned in &pins.downloads {
                assert_eq!(
                    pinned.url,
                    format!(
                        "{CRATES}/{}/{}-{}.crate",
                        pinned.name, pinned.name, pinned.version
                    )
                );
                assert!(
                    pinned
                        .name
                        .bytes()
                        .chain(pinned.version.bytes())
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_.+".contains(&byte)),
                    "{} names no path",
                    pinned.entry
                );
                assert!(matches!(pinned.integrity, Integrity::Sha256(_)));
                assert!(!pins.own.contains(&pinned.entry));
            }
        }
        Err(refusals) => {
            let refused = refusals.refused();
            assert!(!refused.is_empty(), "a refused lock names what it refuses");
            assert!(
                !refusals
                    .to_string()
                    .bytes()
                    .any(|byte| byte.is_ascii_control() && byte != b'\n'),
                "what is said of a refused lock holds no control character"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
