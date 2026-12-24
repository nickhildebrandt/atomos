// SPDX-License-Identifier: Apache-2.0

//! An entity tag and an `If-Match` or `If-None-Match` condition as
//! atomos-s3 reads them (§7: every parser boundary; roadmap M23.1): any
//! bytes read or refused, never a panic; a tag or a condition read written
//! as one that reads the same; every tag of a condition matching itself
//! weakly, and strongly where it is strong.

use atomos_s3::etag::{self, Condition};

/// One run: the bytes as one tag, and as a condition.
fn exercise(data: &[u8]) {
    let Ok(value) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(tag) = etag::read(value) {
        assert_eq!(
            etag::read(&tag.to_string()),
            Ok(tag),
            "a tag read is written as itself"
        );
    }
    let Ok(condition) = Condition::read(value) else {
        return;
    };
    assert_eq!(
        Condition::read(&condition.to_string()),
        Ok(condition.clone()),
        "a condition read is written as one that reads the same"
    );
    if let Condition::Tags(tags) = &condition {
        assert!(!tags.is_empty(), "a condition names one tag at least");
        for tag in tags {
            assert!(
                condition.matches_weakly(tag),
                "a condition matches its own tags weakly"
            );
            if !tag.is_weak() {
                assert!(
                    condition.matches_strongly(tag),
                    "a condition matches its own strong tags strongly"
                );
            }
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
        eprintln!("read_s3_etag: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
