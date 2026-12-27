// SPDX-License-Identifier: Apache-2.0

//! Verifies: decision 0277 §5 (every reader of a person's report is
//! total). Technique: property. Oracle: invariant.
//!
//! A CTRF report a person's suite wrote, as the test daemon reads it for
//! its cases (`atomos_test_record::suite`, decision 0277 §5): any bytes read or
//! refused, never a panic; a report read holds at most its bound of cases,
//! each named and of a duration, and reads the same through the crate's
//! one entry.
//!
//! Checksums: none: a CTRF report carries none.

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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
