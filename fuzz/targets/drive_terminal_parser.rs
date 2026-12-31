// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: REQ-TERMINAL-1, REQ-TERMINAL-2. Technique: fuzz. Oracle:
//! invariant. The terminal emulator's parser (`atomos_terminal_emulator::
//! parser`, VTE 0.80.1's translated), fed what a program inside the
//! terminal writes: the input read as UTF-8, each byte that is none a
//! U+FFFD, character by character -- controls, escape and control
//! sequences, device control strings, OSC strings and their terminators,
//! C0's and C1's. Whatever it is, the parser never panics; a sequence it
//! completes holds no more than 32 parameters, each of 16 bits, no more
//! final ones than it holds, and a string of no more than 4096 characters;
//! and it never completes an APC, PM or SOS string, which VTE ignores.
//! Its seeds are VTE's parser-test's sequences: controls, escapes that
//! designate sets, CSI and DCS of the most parameters, OSC strings ended
//! by each terminator, and a string past its limit.
//!
//! Checksums: none.

use atomos_terminal_emulator::parser::{ARGUMENTS_MAX, Kind, Parser, STRING_MAX};

/// One run.
fn exercise(data: &[u8]) {
    let mut parser = Parser::new();
    for character in String::from_utf8_lossy(data).chars() {
        let kind = parser.feed(character);
        let sequence = parser.sequence();
        assert!(sequence.size() <= ARGUMENTS_MAX);
        assert!(sequence.size_final() <= sequence.size());
        assert!(sequence.string().len() <= STRING_MAX);
        assert!(!matches!(kind, Kind::Apc | Kind::Pm | Kind::Sos));
        if matches!(kind, Kind::Csi | Kind::Dcs) {
            for index in 0..sequence.size() {
                assert!((-1..=0xffff).contains(&sequence.param(index, -1)));
            }
            // What a handler asks of a sequence, of any index.
            let _ = sequence.command();
            let _ = sequence.collect_number(0);
            let _ = sequence.collect_char(0, 0x20, None);
            let _ = sequence.collect_subparams::<4>(sequence.next(0), -1);
        }
    }
}

fn main() {
    atomos_fuzz::run(exercise);
}
