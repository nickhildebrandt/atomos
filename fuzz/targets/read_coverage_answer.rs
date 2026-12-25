// SPDX-License-Identifier: Apache-2.0

//! A coverage run's answer as `atomos test` reads it off a machine's
//! console (`docs/boot/testd.md`, "A service's coverage"; §7: every parser
//! boundary): the lines of one unit's answer among anything else the
//! console said -- a tracefile whole, why none was recorded, one that came
//! short or long, or none yet, never a panic; a tracefile and a reason
//! written as the daemon writes them read back as themselves among it; and
//! the ask `atomos test` writes, read by the daemon as it was written.

use atomos_test_world::coverage::{Answered, Ask, asked, read, read_ask, recorded, unrecorded};

/// One run: the bytes read as a console, the first line naming the unit;
/// and the rest written as an answer and read again.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let (unit, console) = text.split_once('\n').unwrap_or((&text, ""));
    if unit.contains(char::is_whitespace) || unit.is_empty() {
        return;
    }
    if let Some(Answered::Garbled { said, heard }) = read(console, unit) {
        assert_ne!(said, Some(heard));
    }
    let tracefile: String = console
        .split_terminator('\n')
        .flat_map(|line| [line, "\n"])
        .collect();
    let said = recorded(unit, &tracefile).join("\n");
    assert_eq!(read(&said, unit), Some(Answered::Recorded(tracefile)));
    // The ask: any line read as one or none, and one written read back.
    let _ = read_ask(console);
    let places: Vec<String> = console
        .split('\n')
        .filter(|line| line.starts_with('/'))
        .map(str::to_owned)
        .collect();
    assert_eq!(
        read_ask(&asked(unit, &places)),
        Some(Ask {
            unit: unit.to_owned(),
            places,
        })
    );
    let why = console.replace(['\n', '\r'], " ");
    assert_eq!(
        read(&unrecorded(unit, &why), unit),
        Some(Answered::Unrecorded(why))
    );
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
        eprintln!("read_coverage_answer: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
