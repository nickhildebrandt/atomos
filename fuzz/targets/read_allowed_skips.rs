// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-CI-25. Technique: property. Oracle: invariant.
//! The skips a run may make, as the CI's driver reads them
//! (`ci/skips-allowed.tsv`, CONTRIBUTING §10): a row a pattern of the
//! shell's, a tab and why. Whoever changes the repository writes it.
//! Whatever it is, it is refused naming its lines, or every reason a row
//! allows is matched without a panic, and a row's own pattern, written
//! without a wildcard, allows itself.
//!
//! Checksums: none.

use atomos_ci::skips::{Allowed, matches};

/// One run: the input as the list, and as reasons to judge by it.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    match Allowed::read(&text) {
        Ok(allowed) => {
            for line in text.lines() {
                let _ = allowed.why(line);
                if let Some((pattern, _)) = line.split_once('\t')
                    && !pattern.contains(['*', '?', '[', '\\'])
                    && !pattern.starts_with('#')
                {
                    assert!(matches(pattern, pattern), "{pattern:?}");
                }
            }
        }
        Err(error) => assert!(!error.wrong.is_empty()),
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
        eprintln!("read_allowed_skips: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
