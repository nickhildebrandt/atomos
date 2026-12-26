// SPDX-License-Identifier: Apache-2.0

//! A problem document as atomos-acme's client reads it (RFC 7807, RFC 8555
//! section 6.7; §7: every parser boundary; decision 0385): any bytes are
//! read or refused at a line and a column within them, never a panic; a
//! problem read, written again, reads as itself; and its status is the one
//! it states, or its kind's.
//!
//! Verifies: REQ-ACME-9, REQ-ACME-19. Technique: fuzz. Oracle: invariant, relation.

use atomos_acme::problem::Problem;

/// One run.
fn exercise(data: &[u8]) {
    match Problem::read(data) {
        Ok(problem) => {
            let written = atomos_acme::json::write(&problem);
            assert_eq!(Problem::read(&written).as_ref(), Ok(&problem));
            assert_eq!(
                problem.http_status(),
                problem.status.unwrap_or_else(|| problem.kind.status())
            );
        }
        Err(refused) => {
            // A line ends as the location counts it: a line feed, a carriage
            // return and a line feed, or a carriage return alone.
            let breaks = data
                .iter()
                .enumerate()
                .filter(|(at, byte)| {
                    **byte == b'\n' || (**byte == b'\r' && data.get(at + 1) != Some(&b'\n'))
                })
                .count();
            assert!(refused.at.line() <= u64::try_from(breaks).expect("a count") + 1);
            assert!(refused.at.line() >= 1, "{refused}");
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
        eprintln!("read_acme_problem: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
