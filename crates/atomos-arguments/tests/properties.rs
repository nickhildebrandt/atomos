// SPDX-License-Identifier: MIT OR Apache-2.0

//! The reader's invariants over any words: drawn from pieces that reach
//! every partition of the tree of every kind -- each command's word and a
//! near miss, each flag whole, by a prefix and by its letter, with and
//! without its argument, `--`, `-`, operands, empty words and bytes that
//! are no UTF-8.

mod common;

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;

use atomos_arguments::{Abbreviation, Asked, Environment, Source, answer, help, read};
use proptest::prelude::{Just, Strategy, prop_oneof};

use common::PROGRAM;

/// The pieces a command line is drawn from.
const PIECES: &[&[u8]] = &[
    b"install",
    b"instal",
    b"admin",
    b"add",
    b"list",
    b"run",
    b"__complete",
    b"-v",
    b"--verbose",
    b"--verb",
    b"--yes",
    b"--ye",
    b"--yes=sda",
    b"--y=sda",
    b"--json",
    b"--j",
    b"-s",
    b"--settings",
    b"--set=s.yaml",
    b"--format=j",
    b"--format",
    b"--format=",
    b"--cache-size",
    b"--cache-size=12",
    b"--cache=x",
    b"--programs=p",
    b"--right",
    b"--right=build",
    b"--r=pub",
    b"--beside",
    b"--disk=d",
    b"-c",
    b"-c9",
    b"-vc",
    b"-vs",
    b"--mail=m",
    b"--key",
    b"--help",
    b"--he",
    b"--version",
    b"--",
    b"-",
    b"---",
    b"--=",
    b"-x",
    b"machine",
    b"config.yaml",
    b"",
    b"\xff\xfe",
];

/// A command line of up to twelve pieces.
fn command_line() -> impl Strategy<Value = Vec<OsString>> {
    proptest::collection::vec(
        prop_oneof![
            8 => proptest::sample::select(PIECES).prop_map(|piece| OsStr::from_bytes(piece).to_os_string()),
            1 => proptest::collection::vec(proptest::num::u8::ANY, 0..6)
                .prop_map(|bytes| OsStr::from_bytes(&bytes).to_os_string()),
            1 => Just(OsString::from("--settings=")),
        ],
        0..12,
    )
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-ARG-13, REQ-ARG-6. Technique: property. Oracle:
    /// invariant -- any words are read or refused, never a panic; every
    /// operand handed back is a word given, in the order given; the help
    /// of every path read is written.
    #[test]
    fn any_words_are_read_or_refused_and_every_operand_is_a_word_given(
        words in command_line(),
        posixly_correct in proptest::bool::ANY,
    ) {
        let environment = Environment {
            posixly_correct,
            ..Environment::default()
        };
        match read(&PROGRAM, &words, &environment) {
            Ok(Asked::Run(invocation)) => {
                let mut rest = words.iter();
                for operand in &invocation.operands {
                    proptest::prop_assert!(
                        rest.any(|word| word == operand),
                        "{operand:?} is no word given after the one before it: {words:?}"
                    );
                }
                proptest::prop_assert_eq!(invocation.operands.len(), invocation.assigned.len());
                proptest::prop_assert!(!help(&PROGRAM, &invocation.path).is_empty());
            }
            Ok(Asked::Help(path)) => {
                proptest::prop_assert!(help(&PROGRAM, &path).starts_with("Usage: "));
            }
            Ok(Asked::Version) => {
                proptest::prop_assert!(words.iter().any(|word| word.as_bytes().starts_with(b"--v")));
            }
            Err(error) => {
                let report = error.report(OsStr::new("atomos"));
                proptest::prop_assert!(report.starts_with(b"atomos: "));
                proptest::prop_assert!(report.ends_with(b" --help' for more information.\n"));
                proptest::prop_assert_eq!(error.status, PROGRAM.usage);
            }
        }
        let mut typed = words.clone();
        typed.push(OsString::new());
        let _answer = answer(&PROGRAM, &typed, &environment);
    }

    /// Verifies: REQ-ARG-5. Technique: property. Oracle: invariant, read
    /// from the words themselves -- a flag taken only whole was given as
    /// `--name` or `--name=...` in some word; a flag read as given by a
    /// prefix stands in some word as a proper prefix of its long name; and
    /// the invocation says it was named whole exactly when no flag was
    /// read so.
    #[test]
    fn a_whole_flag_is_never_taken_by_a_prefix(words in command_line()) {
        if let Ok(Asked::Run(invocation)) = read(&PROGRAM, &words, &Environment::default()) {
            // What follows `--` in a word that begins with it, up to `=`.
            let names: Vec<&[u8]> = words
                .iter()
                .filter_map(|word| word.as_bytes().strip_prefix(b"--"))
                .map(|rest| rest.split(|byte| *byte == b'=').next().unwrap_or(rest))
                .filter(|name| !name.is_empty())
                .collect();
            for given in &invocation.given {
                let Some(long) = given.flag.long else { continue };
                let long = long.as_bytes();
                if given.flag.abbreviation == Abbreviation::Whole && given.source != Source::Variable {
                    proptest::prop_assert!(
                        names.contains(&long),
                        "{:?} taken, but no word names it whole: {words:?}",
                        given.flag.long
                    );
                }
                if given.source == Source::Prefix {
                    proptest::prop_assert!(
                        names.iter().any(|name| name.len() < long.len() && long.starts_with(name)),
                        "{:?} read as given by a prefix no word holds: {words:?}",
                        given.flag.long
                    );
                }
            }
            proptest::prop_assert_eq!(
                invocation.named_whole(),
                invocation.given.iter().all(|given| given.source != Source::Prefix)
            );
        }
    }
}
