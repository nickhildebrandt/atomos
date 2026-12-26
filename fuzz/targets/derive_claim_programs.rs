// SPDX-License-Identifier: Apache-2.0

//! A claim's script as `atomos-config`'s reader of the programs a claim
//! runs reads it (`expectations::programs::script`, archreview-r26 R26-6;
//! §7: every parser boundary): the POSIX shell's grammar -- quoting,
//! comments, operators, redirections, compound commands, substitutions,
//! a case's patterns inside them, and the wrappers that run a command of
//! their own. The input is the script, as UTF-8 with what is not replaced.
//!
//! The reader answers, never panics, and what it answers holds: the same
//! script read twice is read alike; a comment line before it changes
//! nothing (XCU 2.3); a script read is the same script wherever its lines
//! begin, so read again after a line of a comment it names the same
//! programs, each a program's name of at least a character. Its seeds are
//! a pipeline with a substitution, a case inside a substitution, `su`'s
//! command line, a wrapper's, `eval` and `trap`, `watch`'s command line,
//! `find`'s `-exec`, functions whose arguments name their commands --
//! called, and never called -- and a here-document refused.

use std::collections::BTreeSet;

use atomos_config::expectations::programs;

fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let mut found = BTreeSet::new();
    let read = programs::script(&text, &mut found);
    let mut again = BTreeSet::new();
    assert_eq!(
        programs::script(&text, &mut again),
        read,
        "a script read twice is read alike"
    );
    assert_eq!(found, again, "a script read twice names the same programs");
    let mut commented = BTreeSet::new();
    let after_a_comment = programs::script(&format!("# awk ls\n{text}"), &mut commented);
    assert_eq!(
        after_a_comment.is_ok(),
        read.is_ok(),
        "a comment line before a script changes whether it is read"
    );
    if read.is_ok() {
        assert_eq!(
            commented, found,
            "a comment line before a script changes its programs"
        );
        assert!(
            found.iter().all(|program| !program.is_empty()),
            "a program of no name: {found:?}"
        );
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
        eprintln!("derive_claim_programs: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
