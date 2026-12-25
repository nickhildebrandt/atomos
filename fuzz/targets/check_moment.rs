// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-ENGINE-1, REQ-ENGINE-3. Technique: fuzz. Oracle: invariant.
//! A moment as the build engine reads one (`atomos_engine::moment`): a
//! backup's snapshot, which `atomos restore --at` takes from a person; a
//! version, which `atomos build` takes from a person through
//! `ATOMOS_BUILD_VERSION`; a moment `atomos scan` recorded; and a release
//! file's date, fetched. Every reader answers a moment or none, never a
//! panic; a moment read by a reader that has a writer -- all but the
//! release file's -- is written back by it as the very text; every moment
//! read is in the years 1970 to 9999; and a moment any reader reads, the
//! stamp of it names again. Its seeds are moments as each is written, the
//! year 0000's January -- which once aborted the readers of a stamp, a
//! version and a recorded moment -- and a leap second.
//!
//! Checksums: none.

use std::time::{SystemTime, UNIX_EPOCH};

use atomos_engine::moment::{
    of_recorded, of_release, of_stamp, of_version, recorded, stamped, versioned,
};

/// The last second four digits of a year write, 9999-12-31T23:59:59Z.
const LAST: u64 = 253_402_300_799;

/// What every moment a reader reads holds: within the years four digits
/// write, and named again by its stamp.
fn held(moment: SystemTime) {
    let seconds = moment
        .duration_since(UNIX_EPOCH)
        .expect("no moment before 1970")
        .as_secs();
    assert!(seconds <= LAST, "a moment past 9999: {seconds}");
    assert_eq!(
        of_stamp(&stamped(moment)),
        Some(moment),
        "a moment its stamp does not name"
    );
}

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Some(moment) = of_stamp(text) {
        held(moment);
        assert_eq!(stamped(moment), text, "a stamp read as another's moment");
    }
    if let Some(moment) = of_version(text) {
        held(moment);
        assert_eq!(versioned(moment), text, "a version read as another's");
    }
    if let Some(moment) = of_recorded(text) {
        held(moment);
        assert_eq!(recorded(moment), text, "a record read as another's moment");
    }
    if let Some(moment) = of_release(text) {
        held(moment);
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
        eprintln!("check_moment: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
