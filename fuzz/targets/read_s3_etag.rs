// SPDX-License-Identifier: Apache-2.0

//! An entity tag and an `If-Match` or `If-None-Match` condition as
//! atomos-s3 reads them (§7: every parser boundary; roadmap M23.1): any
//! bytes read or refused, never a panic; a tag or a condition read written
//! as one that reads the same; every tag of a condition matching itself
//! weakly, and strongly where it is strong.
//!
//! Checksums: none: a request is read whether it is signed or anonymous,
//! and SigV4's signature, where it has one, is `verify`'s to hold.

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
            if !tag.to_string().starts_with("W/") {
                assert!(
                    condition.matches_strongly(tag),
                    "a condition matches its own strong tags strongly"
                );
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
