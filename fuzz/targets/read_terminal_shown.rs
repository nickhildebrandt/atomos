// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: REQ-TERMINAL-16. Technique: fuzz. Oracle: round trip. The
//! one encoding of the screen as shown (`atomos_terminal_emulator::shown`),
//! which the terminal's daemon writes and its view reads: any bytes are
//! read as an item or refused at a byte within them, never a panic, and an
//! item read is written again as exactly the bytes it was read from. Its
//! seeds are a row, a damage, a hyperlink's address and the cursor,
//! written by hand from the encoding's definition.
//!
//! Checksums: none.

use atomos_terminal_emulator::shown;

/// One run.
fn exercise(data: &[u8]) {
    match shown::read(data) {
        Ok((item, length)) => {
            let mut written = Vec::new();
            shown::write(&item, &mut written);
            assert_eq!(Some(written.as_slice()), data.get(..length));
        }
        Err(refusal) => assert!(refusal.at <= data.len()),
    }
}

fn main() {
    atomos_fuzz::run(exercise);
}
