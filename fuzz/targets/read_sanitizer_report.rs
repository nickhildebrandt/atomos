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
        eprintln!("read_sanitizer_report: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
