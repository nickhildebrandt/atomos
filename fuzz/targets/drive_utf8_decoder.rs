// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: REQ-TERMINAL-1, REQ-TERMINAL-2. Technique: fuzz. Oracle:
//! differential and invariant. The terminal emulator's UTF-8 decoder
//! (`atomos_terminal_emulator::utf8`, VTE 0.80.1's, Bjoern Hoehrmann's
//! automaton), fed any bytes: what it decodes, the end flushed, is what
//! the standard library's lossy reading makes of them, each ill-formed
//! sequence one U+FFFD; and it never waits on more than three bytes. Its
//! seeds are VTE's utf8-test's vectors: overlong forms, surrogates, F4 90,
//! the leads F8, FC and FE, and sequences cut short.
//!
//! Checksums: none.

use atomos_terminal_emulator::utf8::{Decoded, Decoder};

/// One run.
fn exercise(data: &[u8]) {
    let mut decoder = Decoder::new();
    let mut text = String::new();
    decoder.decode_into(data, &mut |character| text.push(character));
    text.extend(decoder.flush());
    assert_eq!(text, String::from_utf8_lossy(data));
    let mut pending = 0;
    for &byte in data {
        match decoder.decode(byte) {
            Decoded::Pending => pending += 1,
            _ => pending = 0,
        }
        assert!(pending <= 3);
    }
}

fn main() {
    atomos_fuzz::run(exercise);
}
