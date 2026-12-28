// SPDX-License-Identifier: Apache-2.0

//! A coverage run's answer as `atomos test` reads it off a machine's
//! daemon's line (`docs/boot/testd.md`, "A service's coverage"; §7: every
//! parser boundary): the lines of one unit's answer among anything else the
//! daemon said -- a tracefile whole, why none was recorded, one that came
//! short or long, or none yet, never a panic; a tracefile and a reason
//! written as the daemon writes them read back as themselves among it; and
//! the ask `atomos test` writes, read by the daemon as it was written.
//!
//! The answer is read off the daemon's transcript, among the daemon's other
//! lines. Its seeds are an answer among the daemon's other lines, one that
//! says none, and one whose count does not read.
//!
//! Checksums: none.

use atomos_test_world::coverage::{Answered, Ask, asked, read, read_ask, recorded, unrecorded};

/// One run: the bytes read as what the daemon said, the first line naming
/// the unit; and the rest written as an answer and read again.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let (unit, answered) = text.split_once('\n').unwrap_or((&text, ""));
    // A unit's name holds no white space and no control character
    // (`said::Coverage`): the frame reads no other.
    if unit.is_empty()
        || unit
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return;
    }
    if let Some(Answered::Garbled { said, heard }) = read(answered, unit) {
        assert_ne!(said, Some(heard));
    }
    let tracefile: String = answered
        .split_terminator('\n')
        .flat_map(|line| [line, "\n"])
        .collect();
    let said = recorded(unit, &tracefile).join("\n");
    assert_eq!(read(&said, unit), Some(Answered::Recorded(tracefile)));
    // The ask: any line read as one or none, and one written read back.
    let _ = read_ask(answered);
    let places: Vec<String> = answered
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
    let why = answered.replace(['\n', '\r'], " ");
    assert_eq!(
        read(&unrecorded(unit, &why), unit),
        Some(Answered::Unrecorded(why))
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
