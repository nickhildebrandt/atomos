// SPDX-License-Identifier: Apache-2.0

//! What people's own test suites report, read: JUnit's XML, CTRF 0.4 and
//! TAP 14, each by what the document is and never by its file's name, each
//! total -- every input read or refused (decision 0277 §5, roadmap
//! M3.153).
//!
//! The readers are `atomos-test-record`'s ([`atomos_test_record::suite`]),
//! beside the writers of the same formats, so that each format has its one
//! owner (C-FORMATS-1; coretech-r25): this crate is the test daemon's entry
//! to them, and holds no reader of its own.

#![forbid(unsafe_code)]

pub use atomos_test_record::suite::{
    Case, Error, Format, LONGEST, MOST_CASES, Report, ctrf, junit, read, tap,
};
