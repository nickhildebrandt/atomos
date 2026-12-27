// SPDX-License-Identifier: Apache-2.0

//! Verifies: decision 0277 §5 (every reader of a person's report is
//! total). Technique: property. Oracle: invariant.
//!
//! A CTRF report a person's suite wrote, as the test daemon reads it for
//! its cases (`atomos_test_record::suite`, decision 0277 §5): any bytes read or
//! refused, never a panic; a report read holds at most its bound of cases,
//! each named and of a duration, and reads the same through the crate's
//! one entry.

use atomos_test_record::suite::{Format, MOST_CASES};

/// One run: the bytes read as a CTRF report, and what is read held to its
/// bound and to the one entry's reading.
fn exercise(data: &[u8]) {
    let Ok(cases) = atomos_test_record::suite::ctrf::read(data) else {
        return;
    };
    assert!(cases.len() <= MOST_CASES, "{}", cases.len());
    assert!(
        cases
            .iter()
            .all(|case| !case.name.is_empty() && case.duration.is_some())
    );
    let report = atomos_test_record::suite::read(data).expect("read by its first byte");
    assert_eq!(report.format, Format::Ctrf);
    assert_eq!(report.cases, cases);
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
        eprintln!("read_ctrf_report: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
