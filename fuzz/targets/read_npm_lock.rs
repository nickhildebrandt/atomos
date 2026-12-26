// SPDX-License-Identifier: Apache-2.0

//! npm's `package-lock.json` as atomos-ecosystem reads it (§7: every parser
//! boundary; decision 0326 point 21): a project's lock, which atomos reads
//! before it fetches anything for the project's command. The first byte
//! says whether the project declares a host besides the registry (bit 0)
//! and which processor the build is (bit 1), and the rest is the lock.
//! Whatever is read is pinned or refused: every download over HTTPS on the
//! registry or the declared host, by a SHA-512 or SHA-256; every refusal an
//! entry of the lock; no entry both a download and the project's own or
//! another platform's.
//!
//! Verifies: REQ-ECOSYSTEM-1, REQ-ECOSYSTEM-3, REQ-ECOSYSTEM-5. Technique:
//! fuzz. Oracle: invariant.

use atomos_ecosystem::npm::{Lock, REGISTRY};
use atomos_ecosystem::{Admitted, Platform};

/// The host bit 0 declares.
const DECLARED: &str = "npm.example.org";

/// One run.
fn exercise(data: &[u8]) {
    let [choice, input @ ..] = data else {
        return;
    };
    let hosts = if choice & 1 != 0 {
        &[DECLARED][..]
    } else {
        &[]
    };
    let platform = if choice & 2 != 0 {
        Platform {
            cpu: "arm64",
            ..Platform::BUILD
        }
    } else {
        Platform::BUILD
    };
    let admitted = Admitted::new(hosts.iter().copied(), platform);
    let Ok(lock) = Lock::read(input) else {
        return;
    };
    match lock.pins(&admitted) {
        Ok(pins) => {
            for pinned in &pins.downloads {
                let url = pinned.url.to_ascii_lowercase();
                let host = url
                    .strip_prefix("https://")
                    .and_then(|rest| rest.split(['/', ':', '?', '#']).next())
                    .expect("a download is fetched over HTTPS");
                // As DNS compares names, as the reader does: without the
                // trailing dot of a fully qualified one.
                let host = host.strip_suffix('.').unwrap_or(host);
                assert!(
                    host == REGISTRY || admitted.declares(host),
                    "{} is fetched from {host}",
                    pinned.entry
                );
                assert!(!pins.own.contains(&pinned.entry));
                assert!(!pins.elsewhere.contains(&pinned.entry));
                assert!(
                    pinned.integrity.digest().starts_with("sha512:")
                        || pinned.integrity.digest().starts_with("sha256:")
                );
            }
        }
        Err(refusals) => {
            let refused = refusals.refused();
            assert!(!refused.is_empty(), "a refused lock names what it refuses");
            let said = refusals.to_string();
            assert!(said.contains(&refused[0].entry.escape_debug().to_string()));
            assert!(
                !said
                    .bytes()
                    .any(|byte| byte.is_ascii_control() && byte != b'\n'),
                "what is said of a refused lock holds no control character"
            );
        }
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("read_npm_lock: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
