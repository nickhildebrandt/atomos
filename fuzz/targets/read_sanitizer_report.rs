// SPDX-License-Identifier: Apache-2.0

//! The sanitizers' reports, as the `sanitizers` stage reads what
//! AddressSanitizer, LeakSanitizer and ThreadSanitizer wrote into a log
//! file (decision 0259 §10): any text is read, as far as it holds reports,
//! without a panic; a report read names a place and a kind; and the same
//! text read again reads as the same reports.
//!
//! Checksums: none.

use atomos_ci::sanitizers::report::read;

/// The checkout's root the frames' paths are read against.
const ROOT: &str = "/srv/work/blocks/atomos";

/// One run: the input read as a log file of the sanitizers.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let reports = read(&text, ROOT);
    for report in &reports {
        assert!(!report.place().trim().is_empty());
        assert!(!report.kind.trim().is_empty());
        assert_eq!(report.is_complete(), report.summary.is_some());
        if let Some(culprit) = report.culprit() {
            assert!(!culprit.is_runtime());
        }
    }
    assert_eq!(read(&text, ROOT), reports);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
