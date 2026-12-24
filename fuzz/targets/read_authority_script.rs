// SPDX-License-Identifier: Apache-2.0

//! A package's polkit rules file (decision 0297 point 4), as the build reads
//! it when it compiles the authority's table: the declarative forms alone,
//! anything else refused. Input from the packages an image installs:
//! build-time, still fuzzed. What reads names an action or a beginning of
//! one in each rule, and within its bound of rules.

use atomos_authority_model::action::identifier;
use atomos_authority_model::script::{MOST, read};

/// One run: read the input as a rules file.
fn exercise(data: &[u8]) {
    let Ok(rules) = read(data) else {
        return;
    };
    assert!(rules.len() <= MOST);
    for rule in rules {
        let named = if rule.prefix {
            rule.action.strip_suffix('.').is_some_and(identifier)
        } else {
            identifier(&rule.action)
        };
        assert!(named, "{:?}", rule.action);
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_authority_script: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
