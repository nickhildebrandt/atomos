// SPDX-License-Identifier: Apache-2.0

//! The matcher against the GNU C library's `fnmatch(3)` itself, called
//! through Python's `ctypes` (the workspace links no C function a test
//! could call without `unsafe`, CONTRIBUTING §3): generated patterns and
//! names, every flag, one process for all of them.
//!
//! Bytes are asked of the library in the C locale, where it matches byte
//! by byte as [`matches_bytes`] does. Characters are asked in `C.UTF-8`,
//! where glibc matches by characters and, finding no match, tries again by
//! bytes (`fnmatch.c`): its answer there is its matching by characters
//! wherever the bytes' answer is no, and only there is [`matches()`] held to
//! it. A pattern of a class against a name beyond ASCII is not asked: a
//! class holds ASCII alone here, by the crate's departure; nor is a
//! pattern that holds a `-` and a character beyond U+00FF: a range orders
//! by code points here, and glibc's collation table knows no character
//! beyond U+00FF, by the crate's other departure.
//!
//! The cases whose answers `answered.rs` holds the matcher to (`common`)
//! are asked too, and each written answer is held to the library's.

use std::fmt::Write as _;
use std::io::Write as _;
use std::process::Stdio;

use atomos_fnmatch::{Flags, matches, matches_bytes};
use proptest::prelude::{Strategy, prop};
use proptest::strategy::ValueTree as _;
use proptest::test_runner::TestRunner;

mod common;

/// What a pattern is made of: every character the reading knows, and
/// classes, equivalence classes and collating symbols whole, which
/// characters drawn one by one would seldom make.
const PATTERN_PARTS: &[&str] = &[
    "a",
    "b",
    "z",
    "1",
    ".",
    "/",
    "*",
    "*",
    "?",
    "\\",
    "[",
    "[",
    "]",
    "]",
    "!",
    "^",
    "-",
    ":",
    "=",
    "[:alpha:]",
    "[:digit:]",
    "[:punct:]",
    "[:nosuch:]",
    "[=a=]",
    "[.a.]",
    "[.-.]",
    "[.ab.]",
];

/// What a name is made of.
const NAME_PARTS: &[&str] = &[
    "a", "b", "z", "1", ".", "/", "-", "[", "]", "\\", "!", ":", "=", "*",
];

/// Characters beyond ASCII, of two, three and four bytes, for the
/// patterns and names matched as characters.
const WIDE_PARTS: &[&str] = &[
    "\u{e9}",
    "\u{df}",
    "\u{20ac}",
    "\u{1f600}",
    "[\u{e0}-\u{ea}]",
    "[\u{a0}-\u{ff}]",
];

/// The flags of `bits`, one bit each: `FNM_PATHNAME` 1, `FNM_NOESCAPE` 2
/// and `FNM_PERIOD` 4, as `<fnmatch.h>` defines them, so that the same
/// bits are the library's flag word.
fn flags_of(bits: u8) -> Flags {
    [Flags::PATHNAME, Flags::NOESCAPE, Flags::PERIOD]
        .into_iter()
        .enumerate()
        .filter(|(bit, _)| (bits >> bit) & 1 == 1)
        .fold(Flags::NONE, |all, (_, flag)| all | flag)
}

/// The library's flag word of `flags`: the bits [`flags_of`] reads.
fn bits_of(flags: Flags) -> u8 {
    [Flags::PATHNAME, Flags::NOESCAPE, Flags::PERIOD]
        .into_iter()
        .enumerate()
        .filter(|&(_, flag)| flags.contains(flag))
        .fold(0, |bits, (bit, _)| bits | 1 << bit)
}

/// The cases with answers written down (`common`): a pattern, a name, the
/// flags' bits and the answer.
fn written() -> Vec<(String, String, u8, bool)> {
    let answered = common::ANSWERED
        .iter()
        .map(|&(pattern, name, flags, answer)| {
            (pattern.to_owned(), name.to_owned(), bits_of(flags), answer)
        });
    let limit = common::at_the_class_limit()
        .into_iter()
        .map(|(pattern, answer)| (pattern, "a".to_owned(), 0, answer));
    answered.chain(limit).collect()
}

/// `count` cases drawn from `parts`: a pattern, a name and the flags' bits.
fn drawn(
    count: usize,
    patterns: &[&'static str],
    names: &[&'static str],
) -> Vec<(String, String, u8)> {
    let joined = |parts: Vec<&'static str>, most: usize| {
        prop::collection::vec(prop::sample::select(parts), 0..=most)
            .prop_map(|parts| parts.concat())
    };
    let case = (
        joined(patterns.to_vec(), 7),
        joined(names.to_vec(), 6),
        0_u8..8,
    );
    let mut runner = TestRunner::deterministic();
    (0..count)
        .map(|_| {
            case.new_tree(&mut runner)
                .expect("a case is drawn")
                .current()
        })
        .collect()
}

/// The library's program: each line a case, the flags' word, the pattern
/// and the name parted by tabs, as bytes -- no part of a case holds a tab
/// or a line's end; three lines out, the answers in the C locale and in
/// `C.UTF-8`, a `1` for a match, and the library's version.
const PROGRAM: &str = r#"
import ctypes, locale, sys
fnmatch = ctypes.CDLL("libc.so.6").fnmatch
fnmatch.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int]
cases = []
for line in sys.stdin.buffer:
    word, pattern, name = line.rstrip(b"\n").split(b"\t")
    cases.append((int(word), pattern, name))
for place in ("C", "C.UTF-8"):
    locale.setlocale(locale.LC_CTYPE, place)
    print("".join("1" if fnmatch(p, n, w) == 0 else "0" for w, p, n in cases))
version = ctypes.CDLL("libc.so.6").gnu_get_libc_version
version.restype = ctypes.c_char_p
print(version().decode())
"#;

/// The library's answers to `cases`, in the C locale and in `C.UTF-8`,
/// and its version.
fn asked(cases: &[(String, String, u8)]) -> (Vec<bool>, Vec<bool>, String) {
    let mut input = String::new();
    for (pattern, name, bits) in cases {
        let _ = writeln!(input, "{bits}\t{pattern}\t{name}");
    }
    // A cap on the oracle's memory from its first run (a foreign program
    // fed generated input): two gibibytes, where it needs some tens of
    // mebibytes.
    let mut python = atomos_testkit::run::command("prlimit")
        .args(["--as=2147483648", "--", "python3", "-I", "-c", PROGRAM])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("python3 runs");
    python
        .stdin
        .take()
        .expect("its input")
        .write_all(input.as_bytes())
        .expect("written");
    let output = atomos_testkit::run::finished(python, atomos_testkit::timeout::Timeout::Start)
        .expect("it ends");
    assert!(output.status.success(), "{:?}", output.status);
    let text = String::from_utf8(output.stdout).expect("ASCII");
    let mut lines = text.lines();
    let mut answers = || {
        let line = lines.next().expect("a line of answers");
        line.bytes().map(|digit| digit == b'1').collect()
    };
    let (c, utf8) = (answers(), answers());
    let version = lines.next().expect("the library's version").to_owned();
    (c, utf8, version)
}

/// Verifies: REQ-FORMAT-269. Technique: differential, property (patterns
/// of every character, class and symbol the reading knows, names, every
/// flag). Oracle: reference (glibc's `fnmatch(3)`, through Python's
/// `ctypes`).
#[test]
#[ignore = "an oracle: needs python3 and prlimit, and the mechanism stage runs it"]
fn every_pattern_matches_as_the_c_library_s_fnmatch_answers() {
    let ascii = drawn(60_000, PATTERN_PARTS, NAME_PARTS);
    let wide_patterns = [PATTERN_PARTS, WIDE_PARTS].concat();
    let wide_names = [NAME_PARTS, &WIDE_PARTS[..4]].concat();
    let wide = drawn(40_000, &wide_patterns, &wide_names);
    let written = written();
    let asked_again = written
        .iter()
        .map(|(pattern, name, bits, _)| (pattern.clone(), name.clone(), *bits));
    let cases: Vec<_> = asked_again.chain(ascii).chain(wide).collect();
    let (c, utf8, version) = asked(&cases);
    assert_eq!((c.len(), utf8.len()), (cases.len(), cases.len()));
    let mut differing = Vec::new();
    for ((pattern, name, bits, answer), &bytes) in written.iter().zip(&c) {
        if *answer != bytes {
            differing.push(format!(
                "{pattern:?} {name:?} {bits} written down {answer}: glibc {bytes}"
            ));
        }
    }
    let mut by_characters = 0;
    for (((pattern, name, bits), &bytes), &characters) in cases.iter().zip(&c).zip(&utf8) {
        let flags = flags_of(*bits);
        if matches_bytes(pattern.as_bytes(), name.as_bytes(), flags) != bytes {
            differing.push(format!(
                "{pattern:?} {name:?} {flags:?} as bytes: glibc {bytes}"
            ));
        }
        let classed = pattern.contains("[:") && !name.is_ascii();
        let ranged = pattern.contains('-') && pattern.chars().any(|c| c > '\u{ff}');
        if !bytes && !classed && !ranged {
            by_characters += 1;
            if matches(pattern, name, flags) != characters {
                differing.push(format!(
                    "{pattern:?} {name:?} {flags:?} as characters: glibc {characters}"
                ));
            }
        }
    }
    assert!(
        by_characters > cases.len() / 2,
        "{by_characters} asked by characters"
    );
    assert!(
        differing.is_empty(),
        "{} differ from glibc {version}: {:#?}",
        differing.len(),
        &differing[..differing.len().min(30)]
    );
}
