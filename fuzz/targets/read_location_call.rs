// SPDX-License-Identifier: Apache-2.0

//! A message on the location service's socket, as `atomos-location` reads
//! it into the call it is (§7: every parser boundary; decision 0201): a
//! Varlink call of `de.ts13.atomos.Location`, its parameters those of its
//! method, each of its type and within its bound.
//!
//! What reads holds to those bounds: an application's name printable and
//! no longer than its limit, a distance within the Earth's half
//! circumference, an interval within a day.
//!
//! Checksums: none.

use atomos_location::interface::{APPLICATION, LONGEST_DISTANCE, LONGEST_INTERVAL, Request, read};

/// One run: read the input as one message.
fn exercise(data: &[u8]) {
    let Ok(Request::Watch(watch)) = read(data) else {
        return;
    };
    assert!(!watch.application.is_empty() && watch.application.len() <= APPLICATION);
    assert!(
        watch
            .application
            .bytes()
            .all(|byte| byte.is_ascii_graphic())
    );
    assert!(watch.distance <= LONGEST_DISTANCE);
    assert!(watch.interval <= LONGEST_INTERVAL);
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
        eprintln!("read_location_call: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
