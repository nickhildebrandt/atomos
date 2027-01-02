// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BUILD-737, REQ-BUILD-736. Technique: fuzz. Oracle: invariant.
//! The subordinate ids a user is given, read by `atomos-accounts` as
//! shadow's `newuidmap` reads them (roadmap M15.115; §7: every parser
//! boundary): `/etc/nsswitch.conf` for the one source its `subid:` line
//! names, and `/etc/subuid` or `/etc/subgid`, which root writes and
//! `usermod` and configuration management add to. The reading ends in a
//! source and in ranges, never in a panic; a module's name is a word of the
//! text, a line read written again reads back to itself, and a line's own
//! range is granted to its owner.
//!
//! Its seeds are a Fedora nsswitch.conf naming SSSD, a subuid file by name,
//! by number and in hexadecimal, and lines that run on beside a NIS entry
//! and a line of four fields. Its input comes from: `/etc/nsswitch.conf`,
//! `/etc/subuid` and `/etc/subgid`, written by root, `usermod` and
//! configuration management.
//!
//! Checksums: none.

use atomos_accounts::subid::{self, Owner, Ranges, Source};

/// The longest line shadow reads, as `subordinate_parse`'s buffer holds it.
const LONGEST_LINE: usize = 1023;

/// How many lines a run checks one by one: each check reads every range,
/// so the run stays within the fuzzer's time for any input.
const CHECKED: usize = 64;

/// One run: the input read as nsswitch.conf(5) and as subuid(5).
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    if let Source::Module(name) = subid::source(&text) {
        assert!(
            !name.is_empty()
                && name.len() <= 50
                && name != "files"
                && !name.contains([' ', '\t', '\n', '\0']),
            "a module is one word of at most fifty bytes, and not `files`"
        );
        assert!(text.contains(name), "a module's name is the text's own");
    }
    let ranges = Ranges::read(&text);
    let nobody = |_: &str| None;
    for line in subid::lines(&text).iter().take(CHECKED) {
        let Some(range) = subid::read(line) else {
            continue;
        };
        assert!(
            !range.owner.is_empty() && !range.owner.contains([':', '\0']),
            "an owner is a field of its own"
        );
        let again = format!("{}:{}:{}", range.owner, range.first, range.count);
        if again.len() <= LONGEST_LINE {
            assert_eq!(
                subid::read(&again),
                Some(range),
                "a range written again reads back"
            );
        }
        let owner = Owner {
            name: Some(range.owner),
            uid: u32::MAX,
        };
        if range.count > 0 && range.first.checked_add(range.count).is_some() {
            assert!(
                ranges.grants(owner, &nobody, range.first, range.count),
                "a line's own range is granted to its owner"
            );
        }
        assert!(
            ranges.owned(owner, &nobody).next().is_some(),
            "a line's owner owns a range"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
