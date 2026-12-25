// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-API-8. Technique: syntax. Oracle: relation.
//!
//! A JSON Schema's `pattern`, ECMA-262's, as the workspace's one matcher
//! reads it for CycloneDX's checker and for an API's description (decision
//! 0119, Q-418; section 7: every parser boundary): the input's first line
//! the pattern, the rest a text it is matched against. Read or refused,
//! never a panic, a refusal at a character the pattern has; a pattern read
//! keeps its text; a match ends within the steps it is granted, and a
//! verdict given within fewer steps is the one given within more.

use atomos_ecmascript_pattern::{Pattern, Places};

/// The steps the first match is granted: few, so that the fuzzer meets
/// the budget's end.
const FEW: u64 = 4_096;

/// The steps the second is granted.
const MORE: u64 = 1_000_000;

/// One run: the pattern read, then matched twice.
fn exercise(data: &[u8]) {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    let (source, text) = input.split_once('\n').unwrap_or((input, ""));
    match Pattern::read(source) {
        Err(refused) => assert!(
            refused.at <= source.chars().count(),
            "{refused} is within the pattern"
        ),
        Ok(pattern) => {
            assert_eq!(pattern.source(), source);
            let mut places = Places::new();
            let mut few = FEW;
            let first = pattern.finds(text, &mut few, &mut places);
            let mut more = MORE;
            let second = pattern.finds(text, &mut more, &mut places);
            if let Some(verdict) = first {
                assert_eq!(second, Some(verdict), "more steps change no verdict");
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
        eprintln!("read_ecmascript_pattern: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
