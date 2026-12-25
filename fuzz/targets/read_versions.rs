// SPDX-License-Identifier: Apache-2.0

//! Two Debian versions (Policy 5.6.12), as the build orders a package's
//! candidates and the scanner holds a package to the versions an advisory
//! names (§7: every parser boundary): each version read, and the order of
//! the two, which is a total order whatever the bytes -- the same either way
//! round, and a version equal to itself.
//!
//! The reader answers or refuses, never panics, and stops. The input is the
//! two versions apart by a line feed; a seed is a pair of each kind Policy
//! orders, and one with no second.
//!
//! Checksums: none.

use std::cmp::Ordering;

use atomos_debian::version;

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (one, other) = text.split_once('\n').unwrap_or((text, ""));
    let _ = version::read(one);
    let _ = version::read(other);
    assert_eq!(
        version::compare(one, one),
        Ordering::Equal,
        "a version not equal to itself"
    );
    assert_eq!(
        version::compare(one, other),
        version::compare(other, one).reverse(),
        "an order that is not the same either way round"
    );
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_versions: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
