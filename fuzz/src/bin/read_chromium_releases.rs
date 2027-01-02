// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-DEP-276. Technique: fuzz. Oracle: invariant.
//! Google's listing of Chromium's releases, as its release dashboard
//! answers `fetch_releases` for one channel and one platform, read by the
//! listing's one reader (`atomos_intake::chromiumdash`) for the
//! software-advisory step's lag of an image's browser (roadmap M4.257) and
//! the one upstream watch (roadmap M24.9; 02-watchall; §7: every parser
//! boundary). The listing comes from Google's release dashboard, or from
//! whoever answers in its place.
//!
//! The reader answers or refuses, never panics, and stops. What it answers
//! is a listing of the channel and platform asked for, each release dated
//! in UTC: at least one release, its versions each once and in the
//! intake's order, each release's milestone its version's first number
//! and its day a civil date; and the rule's
//! releases of it are as many, each in a series opened no later than it
//! came out. Seeds are Google's own answers: two releases of Stable for
//! Linux as recorded on 2026-12-28, and the empty answer of Extended
//! Stable for Linux.
//!
//! Checksums: none.

use atomos_intake::chromiumdash::{self, STABLE_LINUX};

fn exercise(data: &[u8]) {
    let Ok(listed) = chromiumdash::read(data, STABLE_LINUX) else {
        return;
    };
    assert!(!listed.is_empty(), "a listing of no release read");
    for pair in listed.windows(2) {
        assert!(
            pair[0].version < pair[1].version,
            "versions out of order, or one twice"
        );
    }
    let releases = chromiumdash::releases(&listed);
    assert_eq!(releases.len(), listed.len());
    for (one, release) in listed.iter().zip(&releases) {
        assert_eq!(one.milestone(), one.version.number(0));
        assert_eq!(release.published, one.day());
        assert!(release.series_opened <= release.published);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
