// SPDX-License-Identifier: Apache-2.0

//! A forecast the service held, as `atomos-forecasts` reads its cache's
//! file back (§7: every parser boundary; decision 0206): bounded as a
//! forecast is, its position a cell's centre, its date an HTTP date.
//!
//! What reads is written again and reads back as itself; its askers
//! forgotten a day after the last of them asked, none is named, and what
//! is left reads back as itself too.

use atomos_forecasts::cache::{ASKED_FOR, read};

/// One run: read the input as a cell's file.
fn exercise(data: &[u8]) {
    let Ok(kept) = read(data) else {
        return;
    };
    assert!(kept.cell().is_some());
    assert_eq!(read(&kept.json()).ok().as_ref(), Some(&kept));
    let latest = kept.askers.iter().map(|asker| asker.at).max().unwrap_or(0);
    let mut forgotten = kept.clone();
    let day_on = latest.saturating_add(ASKED_FOR);
    forgotten.forget(day_on);
    assert!(forgotten.askers.is_empty() || latest > i64::MAX - ASKED_FOR);
    for asker in &kept.askers {
        assert!(!forgotten.asked_by(asker.uid, day_on) || latest > i64::MAX - ASKED_FOR);
    }
    assert_eq!(read(&forgotten.json()).ok().as_ref(), Some(&forgotten));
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
        eprintln!("read_forecasts_kept: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
