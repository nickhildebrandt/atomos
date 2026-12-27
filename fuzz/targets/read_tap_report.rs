// SPDX-License-Identifier: Apache-2.0

//! Verifies: decision 0277 §5 (every reader of a person's report is
//! total). Technique: property. Oracle: invariant.
//!
//! A TAP report a person's suite wrote, as the test daemon reads it for
//! its cases (`atomos_test_record::suite`, decision 0277 §5): any text read or
//! refused, never a panic; a report read holds at most its bound of cases,
//! each named, and a run whose report says no plan is incomplete.
//!
//! Checksums: none: a TAP report carries none.

use atomos_test_record::suite::{Format, MOST_CASES};

/// One run: the bytes, where they are text, read as a TAP report, and
/// what is read held to its bound.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(report) = atomos_test_record::suite::tap::read(text) else {
        return;
    };
    assert_eq!(report.format, Format::Tap);
    assert!(report.cases.len() <= MOST_CASES, "{}", report.cases.len());
    assert!(report.cases.iter().all(|case| !case.name.is_empty()));
    if report.cases.is_empty() && report.incomplete.is_none() {
        assert!(text.contains("1..0"), "a whole run of no case plans none");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
