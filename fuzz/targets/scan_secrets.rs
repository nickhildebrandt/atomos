// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-CI-26. Technique: property. Oracle: invariant.
//! A file as the secrets stage reads it (`atomos_conformance::secret_scan`,
//! decision 0059): its bytes decoded as UTF-16 by a byte-order mark, as
//! UTF-8, or byte by byte, and scanned for a private key's armour, a
//! recovery key whose checksum holds, a service's token and a value given
//! to a secret's name; and a list of the findings a test holds on purpose.
//! Whoever writes a file of the repository writes both. Whatever they are,
//! what every suspect found begins on the line it names, a line of the text
//! as the scan decoded it, counted by its line feeds as an editor counts
//! them; and every row the list keeps is a path and sixteen hexadecimal
//! digits.
//!
//! Checksums: the Bech32m checksum of a recovery key's candidate, which
//! gates that finding alone.

use atomos_conformance::secret_scan::{Suspect, allowed_rows, decoded, fingerprint_input, scan};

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
    let text = decoded(rest);
    let lines = text.matches('\n').count() + 1;
    for suspect in scan(path, rest) {
        assert!(
            (1..=lines).contains(&suspect.line),
            "{suspect:?} of {lines}"
        );
        assert!(begins_on_its_line(&text, &suspect), "{suspect:?}");
        assert!(
            !suspect.found.is_empty() || suspect.line == 1,
            "{suspect:?}"
        );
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

/// Whether what `suspect` found stands in `text` from a place on its line:
/// the line one of the text's, counted from one by its line feeds.
fn begins_on_its_line(text: &str, suspect: &Suspect) -> bool {
    let starts: Vec<usize> = std::iter::once(0)
        .chain(text.match_indices('\n').map(|(at, _)| at + 1))
        .collect();
    suspect
        .line
        .checked_sub(1)
        .and_then(|index| starts.get(index))
        .is_some_and(|start| {
            let rest = &text[*start..];
            let length = rest.find('\n').unwrap_or(rest.len());
            rest.find(&suspect.found).is_some_and(|at| at <= length)
        })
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
