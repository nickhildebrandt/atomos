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

use atomos_ci::skips::Allowed;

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
                    && !line.trim().is_empty()
                {
                    assert!(allowed.why(pattern).is_some(), "{pattern:?}");
                }
            }
        }
        Err(error) => assert!(!error.wrong.is_empty()),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
