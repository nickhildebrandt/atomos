// SPDX-License-Identifier: Apache-2.0

//! A weekly time, a site's `hours` (decision 0084), as
//! `atomos_config::schema::weekly_time::read` reads it: read or refused,
//! never a panic; a weekly time read is written as its very text and reads
//! back as itself, and holds some of the week and never more than all of
//! it, all of it only as `always`.
//!
//! Checksums: none.

/// One run: the bytes as the input.
fn exercise(data: &[u8]) {
    use atomos_config::schema::weekly_time::{WEEK, WeeklyTime, read};
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(hours) = read(text) {
        assert_eq!(hours.to_string(), text);
        assert_eq!(read(&hours.to_string()).ok(), Some(hours.clone()));
        assert!(hours.minutes().get() <= WEEK);
        assert_eq!(hours.minutes().get() == WEEK, hours == WeeklyTime::always());
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
