// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-CI-26. Technique: property. Oracle: invariant.
//! A file as the secrets stage reads it (`atomos_conformance::secret_scan`,
//! decision 0059): its bytes decoded as UTF-16 by a byte-order mark, as
//! UTF-8, or byte by byte, and scanned for a private key's armour, a
//! recovery key whose checksum holds, a service's token and a value given
//! to a secret's name; and a list of the findings a test holds on purpose.
//! Whoever writes a file of the repository writes both. Whatever they are,
//! every suspect is on a line of the text, and every row the list keeps is
//! a path and sixteen hexadecimal digits.

use atomos_conformance::secret_scan::{allowed_rows, fingerprint_input, scan};

/// The paths a file is scanned at: a source, where only a literal's value
/// counts, a configuration and a vault, each read its own way.
const PATHS: [&str; 3] = ["crates/a/src/lib.rs", "etc/app.yaml", "keys/x.vault"];

/// One run: the first byte picks the path, the rest is the file; the whole
/// input is the list as well.
fn exercise(data: &[u8]) {
    let Some((pick, rest)) = data.split_first() else {
        return;
    };
    let path = PATHS[usize::from(*pick) % PATHS.len()];
    let lines = rest.iter().filter(|byte| **byte == b'\n').count() + 1;
    for suspect in scan(path, rest) {
        // UTF-16 holds a line's end in two bytes, so a line is never past
        // the bytes' own count.
        assert!(suspect.line <= lines.max(rest.len() / 2 + 1), "{suspect:?}");
        let _ = fingerprint_input(&suspect.found);
    }
    let (rows, _) = allowed_rows(&String::from_utf8_lossy(data));
    for (path, digest) in rows.keys() {
        assert!(!path.is_empty(), "{path:?}");
        assert!(
            digest.len() == 16 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "{digest:?}"
        );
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
        eprintln!("scan_secrets: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
