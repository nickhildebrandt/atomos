// SPDX-License-Identifier: Apache-2.0

//! The note of a system's beginning a push cut short, as the writer reads
//! it from the ESP (roadmap M9.82, §7: every parser boundary): bytes anyone
//! who reaches the ESP may have written, which is not signed. Whatever they
//! are, the reader refuses them or reads a note whose beginning is shorter
//! than its system and whose system fits its partition -- never a crash --
//! and what it read, written again as the writer notes it, is those very
//! bytes and reads back the same.

use atomos_update::manifest::Part;
use atomos_update::prefix::Prefix;

/// One run: read the note, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    if let Ok(prefix) = Prefix::read(data) {
        assert!(prefix.written.bytes > 0);
        assert!(prefix.written.bytes < prefix.system.bytes);
        assert!(prefix.system.bytes <= Part::System.largest());
        assert_eq!(prefix.text().as_bytes(), data);
        assert_eq!(Prefix::read(prefix.text().as_bytes()), Ok(prefix));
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
        eprintln!("read_update_prefix: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
