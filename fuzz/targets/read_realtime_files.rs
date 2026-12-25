// SPDX-License-Identifier: Apache-2.0

//! The files the grant of realtime scheduling judges a caller by (decision
//! 0253; CONTRIBUTING.md 7: every parser boundary), the first byte
//! choosing:
//!
//! - `0`: the rest as a process's `/proc/<pid>/limits`, through
//!   `atomos_realtime::limits::read`: a timeout read is the one its line
//!   says, and written again as the kernel writes it, reads back the same;
//!   and the grant's judgment of it holds exactly where its hard limit is
//!   at most the bound;
//! - `1`: the rest as logind's record of a session, through
//!   `atomos_peer::session::read`: a session read in the foreground is on
//!   a seat its `SEAT=` line names and says `ACTIVE=1`;
//! - `2`: the rest as logind's record of a person, through
//!   `atomos_peer::logind::active_seats`: every seat read is a word of its
//!   `ACTIVE_SEATS=` line.
//!
//! The limits are the caller's own, which it sets as it likes; logind's
//! records name what any process names in part -- a PAM service, a seat.
//!
//! Checksums: none.

use atomos_peer::{logind, session};
use atomos_realtime::grant::{self, MOST_REALTIME_TIME};
use atomos_realtime::limits;

/// The rest as a process's limits.
fn limits_of(text: &str) {
    let Ok(timeout) = limits::read(text) else {
        return;
    };
    let word = |limit: Option<u64>| limit.map_or("unlimited".to_owned(), |n| n.to_string());
    let again = format!(
        "Max realtime timeout      {} {} us\n",
        word(timeout.soft),
        word(timeout.hard)
    );
    assert_eq!(
        limits::read(&again).ok(),
        Some(timeout),
        "a timeout written again reads back otherwise"
    );
    assert_eq!(
        grant::timed(1, timeout).is_ok(),
        timeout.hard.is_some_and(|hard| hard <= MOST_REALTIME_TIME),
        "the bound judged otherwise than the hard limit says"
    );
}

/// The rest as logind's record of a session.
fn session_of(text: &str) {
    let Ok(record) = session::read(text) else {
        return;
    };
    if let Some(seat) = &record.seat {
        assert!(
            text.lines().any(|line| line == format!("SEAT={seat}")),
            "a seat read that no line says"
        );
        assert!(seat.starts_with("seat"), "a seat of no seat's name");
    }
    if record.in_foreground() {
        assert!(record.seat.is_some(), "in the foreground of no seat");
        assert!(
            text.lines().any(|line| line == "ACTIVE=1"),
            "in the foreground, though no line says it is active"
        );
    }
}

/// The rest as logind's record of a person.
fn person_of(text: &str) {
    let seats = logind::active_seats(text);
    if let Some(line) = text.lines().find_map(|line| line.strip_prefix("ACTIVE_SEATS=")) {
        let words: Vec<&str> = line.split_ascii_whitespace().collect();
        assert_eq!(seats, words, "seats read that the line does not say");
    } else {
        assert!(seats.is_empty(), "seats read where no line says any");
    }
}

/// One run.
fn exercise(data: &[u8]) {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    match selector % 3 {
        0 => limits_of(text),
        1 => session_of(text),
        _ => person_of(text),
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
        eprintln!("read_realtime_files: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
