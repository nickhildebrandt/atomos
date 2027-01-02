// SPDX-License-Identifier: GPL-3.0-or-later

//! A folder's `.hidden` list, its names taken by `atomos-files-model`'s
//! `hidden` as GIO takes them for GNOME Files 52 (CONTRIBUTING.md 7: every
//! parser boundary; any folder Files shows may hold one, written by anybody
//! who can write there). Every input has a meaning, so the function is no
//! parser and the target is no `read_` (§5d rule 17). What is checked, and
//! nothing more:
//!
//! - the bytes are taken without a panic, and within AFL's timeout however
//!   many lines they hold;
//! - every name taken is a line of the input that can name an entry: not
//!   empty, no slash, no longer than `NAME_MAX`, within the bytes read;
//! - no more than the bound's count of names is taken, and the rest is said
//!   passed over exactly where the input holds more lines that name an
//!   entry, or more bytes, than the bounds;
//! - the same names are taken through a reader that hands three bytes at a
//!   time, lines straddling its fills;
//! - the scan for one name answers as the set does, for the first lines of
//!   the input and a name of none.
//!
//! Checksums: none.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io::BufReader;
use std::os::unix::ffi::OsStrExt as _;

use atomos_files_model::hidden::{LONGEST_FILE, MOST_NAMES, Scan, list, scanned};

/// The most distinct lines of one input whose scan is held to the set's
/// answer: each scan reads the input again, which a long input's every
/// line would take past AFL's timeout.
const LINES_SCANNED: usize = 64;

/// One run.
fn exercise(data: &[u8]) {
    let taken = list(data);
    let lines: Vec<&[u8]> = data[..data.len().min(LONGEST_FILE)]
        .split(|byte| *byte == b'\n')
        .collect();
    let naming = lines
        .iter()
        .filter(|line| !line.is_empty() && line.len() <= 255 && !line.contains(&b'/'))
        .count();
    assert!(taken.len() <= MOST_NAMES, "at most the bound's names");
    assert_eq!(
        taken.passed_over(),
        data.len() > LONGEST_FILE || naming > MOST_NAMES,
        "passed over where the input goes on past a bound"
    );
    assert_eq!(
        list(BufReader::with_capacity(3, data)),
        taken,
        "the same names, however the bytes come"
    );
    let distinct: BTreeSet<&[u8]> = lines.iter().copied().collect();
    for name in taken.names() {
        let bytes = name.as_bytes();
        assert!(
            !bytes.is_empty() && bytes.len() <= 255,
            "a name an entry can have"
        );
        assert!(!bytes.contains(&b'/'), "no slash in a name");
        assert!(distinct.contains(bytes), "a name is a line read");
    }
    let asked = distinct
        .iter()
        .copied()
        .take(LINES_SCANNED)
        .chain([&b"a name of no line\xff"[..]]);
    for name in asked {
        let name = OsStr::from_bytes(name);
        let expected = if taken.holds(name) {
            Scan::Named
        } else if taken.passed_over() {
            Scan::PassedOver
        } else {
            Scan::Unnamed
        };
        assert_eq!(scanned(data, name), expected, "the scan answers as the set");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
