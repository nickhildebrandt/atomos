// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PERM-115. Technique: fuzz. Oracle: invariant.
//!
//! A file of the bus's policy, `dbus-daemon`'s configuration format as the
//! policy compiler reads it (roadmap M22.37, `atomos_bus::policy`), from
//! whatever a package or a person put into a policy's directory (§7: every
//! parser boundary). The reading ends in a document or a refusal, never in
//! a panic; a document read is UTF-8 throughout, every rule and refusal is
//! placed within the text by a line and a column from one, and every rule
//! read is written as its file would write it and read again as the same
//! rule. A document read is compiled too, on a machine of no file and no
//! account: compiled or refused, never a panic.

use atomos_bus::broker::Scope;
use atomos_bus::policy::document::{self, Part};
use atomos_bus::policy::{Accounts, Policy, Rule, compile_text};
use atomos_yaml::Location;

/// Whether `at` is a place within a text of `length` bytes.
fn within(at: Location, length: usize) -> bool {
    at.line() >= 1 && at.column() >= 1 && at.offset() <= length
}

/// `rule` written in a file of its own, read: the rule it reads as.
fn reread(rule: &Rule) -> (atomos_bus::policy::Verdict, atomos_bus::policy::Permission) {
    let text = format!("<busconfig><policy context=\"default\">{rule}</policy></busconfig>");
    let read = document::read(text.as_bytes()).expect("a rule written reads");
    let [Part::Policy { rules, .. }] = read.parts.as_slice() else {
        panic!("a rule written reads as one policy: {text}")
    };
    let [stated] = rules.as_slice() else {
        panic!("a rule written reads as one rule: {text}")
    };
    (stated.verdict, stated.permission.clone())
}

/// One run.
fn exercise(data: &[u8]) {
    match document::read(data) {
        Ok(read) => {
            let text = std::str::from_utf8(data).expect("a document read is UTF-8");
            for part in &read.parts {
                let at = match part {
                    Part::Policy { rules, at, .. } => {
                        for stated in rules {
                            assert!(within(stated.at, data.len()), "a rule is placed");
                            let rule = Rule::base(stated.verdict, stated.permission.clone());
                            assert_eq!(
                                reread(&rule),
                                (stated.verdict, stated.permission.clone()),
                                "a rule written reads as itself: {rule}"
                            );
                        }
                        *at
                    }
                    Part::Include { at, .. }
                    | Part::Directory { at, .. }
                    | Part::Limit { at, .. } => *at,
                };
                assert!(within(at, data.len()), "a part is placed");
            }
            let _ = compile_text(
                Policy::of(Scope::System),
                "/usr/share/dbus-1/system.d/fuzzed.conf",
                text,
                &Accounts::default(),
            );
        }
        Err(refused) => assert!(
            within(refused.at, data.len()),
            "a refusal is placed within the text: {refused}"
        ),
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
        eprintln!("read_bus_policy: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
