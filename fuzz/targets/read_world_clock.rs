// SPDX-License-Identifier: Apache-2.0

//! The world's clock as a line (decision 0132), read as the prober reads
//! `atomos test`'s answer on its port and its daemon's at its socket, and as
//! both answerers read a question (§7: every parser boundary): an answer --
//! its question's number, a time or why there is none -- or a refusal, never
//! a panic; each read written back as itself.
//!
//! Checksums: none.

use atomos_test_world::clock;

/// One run: the line read as an answer and as a question, each written back
/// and read again as itself.
fn exercise(data: &[u8]) {
    let line = String::from_utf8_lossy(data);
    if let Ok(answer) = clock::read(&line) {
        let written = match &answer.time {
            Ok(time) => clock::answer(answer.number, Ok(*time)),
            Err(why) => clock::answer(answer.number, Err(&why.0)),
        };
        assert_eq!(clock::read(&written), Ok(answer));
    }
    if let Some(number) = clock::asked(&line) {
        assert_eq!(clock::asked(&clock::question(number)), Some(number));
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
        eprintln!("read_world_clock: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
