// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-FORMAT-269, REQ-FORMAT-270. Technique: fuzz. Oracle: invariant.
//! A shell pattern and a name as `atomos-fnmatch` matches every pattern of
//! atomos -- systemd's presets, dpkg's filters, kmod's aliases, the CI's
//! lists (roadmap M0.560; CONTRIBUTING.md 7: every parser boundary,
//! patterns a package ships and patterns a person writes). The input's
//! first byte is the flags, the rest the pattern and the name, parted by
//! the first NUL. What is checked, and nothing more:
//!
//! - every pattern and name is answered, never a panic, and the same each
//!   time, as bytes and as characters;
//! - a pattern and a name of ASCII are answered alike as bytes and as
//!   characters: they are the same text;
//! - the literal pattern of a text matches that text, as the name does
//!   its own literal pattern, whatever either holds.
//!
//! A pattern that takes too long is the fuzzer's time-out: the matching's
//! steps are bounded by the lengths (REQ-FORMAT-270).
//!
//! Checksums: none.

use atomos_fnmatch::{Flags, literal, matches, matches_bytes};

/// The flags the first byte's three low bits name.
fn flags_of(byte: u8) -> Flags {
    [Flags::PATHNAME, Flags::NOESCAPE, Flags::PERIOD]
        .into_iter()
        .enumerate()
        .filter(|(bit, _)| (byte >> bit) & 1 == 1)
        .fold(Flags::NONE, |all, (_, flag)| all | flag)
}

/// One run.
fn exercise(data: &[u8]) {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let flags = flags_of(first);
    let (pattern, name) = rest
        .iter()
        .position(|&byte| byte == 0)
        .map_or((rest, &[][..]), |at| (&rest[..at], &rest[at + 1..]));
    let bytes = matches_bytes(pattern, name, flags);
    assert_eq!(
        matches_bytes(pattern, name, flags),
        bytes,
        "the same each time"
    );
    let (pattern, name) = (
        String::from_utf8_lossy(pattern),
        String::from_utf8_lossy(name),
    );
    let characters = matches(&pattern, &name, flags);
    assert_eq!(
        matches(&pattern, &name, flags),
        characters,
        "the same each time"
    );
    if pattern.is_ascii() && name.is_ascii() {
        assert_eq!(
            characters, bytes,
            "{pattern:?} {name:?}: ASCII alike as bytes and characters"
        );
    }
    for text in [&pattern, &name] {
        assert!(
            matches(&literal(text), text, Flags::NONE),
            "{text:?} matches its literal pattern"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
