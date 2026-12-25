// SPDX-License-Identifier: GPL-3.0-or-later

//! What `atomos-notifications` reads from outside: its record on disk and
//! the markup of every body an application sends (CONTRIBUTING.md 7: every
//! parser boundary). The first byte chooses; the rest is the input, as
//! UTF-8 (anything else is no input: the bus and the file are text). What
//! is checked, and nothing more:
//!
//! - `0` (even): the rest as a record, through `record::read`: it reads or
//!   fails naming a line within the text, never panics; a store that reads
//!   is within its bounds, and written reads back equal;
//! - `1` (odd): the rest as a body, through `markup::reduced`: it never
//!   panics, reducing again changes nothing, and the result holds no
//!   control character the input did not; and through `markup::bounded`,
//!   to half the first byte's value in bytes: within it, reduced, and
//!   bounded again the same.
//!
//! Checksums: none.

use atomos_notifications::markup::{bounded, reduced};
use atomos_notifications::record::{read, written};
use atomos_notifications::store::{KEPT, PER_APP};

fn exercise(data: &[u8]) {
    let Some((choice, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    if choice % 2 == 0 {
        match read(text) {
            Ok(store) => {
                assert!(store.notifications().len() <= KEPT);
                for kept in store.notifications() {
                    let same = store
                        .notifications()
                        .iter()
                        .filter(|other| other.application() == kept.application())
                        .count();
                    assert!(same <= PER_APP);
                }
                assert_eq!(read(&written(&store)), Ok(store));
            }
            Err(malformed) => {
                assert!(malformed.line >= 1 && malformed.line <= text.lines().count().max(1))
            }
        }
    } else {
        let once = reduced(text);
        assert_eq!(reduced(&once), once);
        assert!(
            once.chars()
                .filter(|letter| letter.is_control())
                .all(|letter| text.contains(letter))
        );
        let bytes = usize::from(choice / 2);
        let cut = bounded(text, bytes);
        assert!(cut.len() <= bytes);
        assert_eq!(reduced(&cut), cut);
        assert_eq!(bounded(&cut, bytes), cut);
        if once.len() <= bytes {
            assert_eq!(cut, once);
        }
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
        eprintln!("read_notification_record: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
