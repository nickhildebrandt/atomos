// SPDX-License-Identifier: Apache-2.0

//! An upstream's version, as the one upstream watch reads it out of a
//! release's tag, file name or feed before the intake's rule orders it
//! (`atomos_intake::version`; roadmap M24.9; §7: every parser boundary).
//!
//! The reader answers or refuses, never panics, and stops. What it answers
//! says itself as it was written, is read again as the same version, and
//! is ordered as a total order: equal to itself, and a pre-release of it
//! before it; its canonical form is read as the same version. Seeds are
//! versions as the base's upstreams and the Cargo lock write them.
//!
//! Checksums: none.

use atomos_intake::version::{self, Depth};

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(version) = version::read(text) else {
        return;
    };
    assert_eq!(
        version.as_str(),
        text,
        "a version said otherwise than written"
    );
    let again = version::read(version.as_str()).expect("a version read again");
    assert_eq!(again, version, "a version read again as another");
    assert_eq!(version.cmp(&again), std::cmp::Ordering::Equal);
    for depth in [Depth::ONE, Depth::TWO, Depth::THREE] {
        assert_eq!(version.series(depth), again.series(depth));
    }
    // The canonical form parts every run of a pre-release by a dot, and so
    // may be longer than the longest text read.
    if version.canonical().len() <= version::MAX_LENGTH {
        let canonical = version::read(&version.canonical()).expect("the canonical form read");
        assert_eq!(
            canonical, version,
            "the canonical form read as another version"
        );
        assert_eq!(canonical.canonical(), version.canonical());
    }
    // A pre-release goes before the build metadata, which is no part of
    // the order.
    let (release, build) = text.split_at(text.find('+').unwrap_or(text.len()));
    if !version.is_development(false)
        && let Ok(earlier) = version::read(&format!("{release}-rc1{build}"))
    {
        assert!(earlier < version, "a pre-release after its release");
        assert!(earlier.is_development(false));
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
        eprintln!("read_upstream_version: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
