// SPDX-License-Identifier: Apache-2.0

//! Go's `go.sum` with `go.mod` as atomos-ecosystem reads and pins them (§7:
//! every parser boundary; decision 0326 point 21): a project's lock, which
//! atomos reads before it fetches anything for the project's command. What
//! comes before the input's first NUL is `go.sum`, what follows it
//! `go.mod`. Whatever is read is pinned or refused: every download a file
//! of Go's module proxy, by an `h1:`, at a path that stays below the
//! proxy's root; every refusal an entry, said with no control character.
//!
//! The lock comes from whoever writes the project's lock: the project's
//! authors, and every module's author whose path the lock repeats. Its
//! seeds are the parity project's, which the oracle test builds with Go
//! without a network, and a lock of every kind of line and replacement.
//!
//! Verifies: REQ-ECOSYSTEM-12. Technique: fuzz. Oracle: invariant.
//!
//! Checksums: none: an `h1:` the lock holds pins a module it names, and
//! no hash is taken over `go.sum` or `go.mod` themselves.

use atomos_ecosystem::Integrity;
use atomos_ecosystem::go::{Lock, PROXY};

/// One run.
fn exercise(data: &[u8]) {
    let (go_sum, go_mod) = data
        .iter()
        .position(|byte| *byte == 0)
        .map_or((data, &[][..]), |at| (&data[..at], &data[at + 1..]));
    let Ok(lock) = Lock::read(go_sum, go_mod) else {
        return;
    };
    match lock.pins() {
        Ok(pins) => {
            for pinned in &pins.downloads {
                let below = pinned
                    .url
                    .strip_prefix(&format!("{PROXY}/"))
                    .expect("a download is the proxy's");
                assert!(
                    below
                        .split('/')
                        .all(|part| !part.is_empty() && part != "." && part != ".."),
                    "{below} stays below the proxy's root"
                );
                assert!(matches!(
                    pinned.integrity,
                    Integrity::GoZip(_) | Integrity::GoMod(_)
                ));
            }
        }
        Err(refusals) => {
            assert!(!refusals.refused().is_empty());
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
