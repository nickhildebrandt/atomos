// SPDX-License-Identifier: Apache-2.0

//! A bug of Mozilla's Bugzilla, as its REST interface answers the fields
//! the upstream watch asks of it for the conditions it watches
//! (`atomos_ci::watch::browsers::bug::read`; roadmap M24.85; §7: every
//! parser boundary).
//!
//! The reader answers or refuses, never panics, and stops. What it answers
//! is one bug; a release it names is one of a fix, a whole number above
//! nought. Seeds are a bug fixed in a release, a duplicate and an open one,
//! as Bugzilla answered on 2026-12-29.
//!
//! Checksums: none.

use atomos_ci::watch::browsers::bug::read;

fn exercise(data: &[u8]) {
    if let Ok(bug) = read(data) {
        assert!(
            bug.release().is_none_or(|release| release > 0),
            "a release of nought"
        );
        assert!(!bug.fixed() || bug.resolved(), "fixed and not resolved");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
