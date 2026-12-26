// SPDX-License-Identifier: Apache-2.0

//! A weekly time, a site's `hours` (decision 0084), as
//! `atomos_config::schema::weekly_time::read` reads it: read or refused,
//! never a panic; a weekly time read is written as its very text and reads
//! back as itself, and holds some of the week and never more than all of
//! it, all of it only as `always`.

/// One run: the bytes as the input.
fn exercise(data: &[u8]) {
    use atomos_config::schema::weekly_time::{WEEK, read};
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(hours) = read(text) {
        assert_eq!(hours.to_string(), text);
        assert_eq!(read(&hours.to_string()).ok(), Some(hours.clone()));
        assert!(hours.minutes().get() <= WEEK);
        assert_eq!(hours.minutes().get() == WEEK, hours.is_always());
    }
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
        eprintln!("read_weekly_time: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
