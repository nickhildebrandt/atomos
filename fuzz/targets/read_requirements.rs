// SPDX-License-Identifier: Apache-2.0

//! What an image needs of a machine's hardware, as a machine reads it from
//! the two lines of an update's manifest before the signature over them is
//! checked (decision 0099, §7: every parser boundary). Whatever the text
//! is, the reader refuses it or reads requirements whose recommended level
//! asks at least the minimum everywhere, written again as the very text
//! they were read from -- never a crash.
//!
//! Checksums: none.

use atomos_hardware::requirements::read;

/// One run: read the requirements, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    if let Ok(requirements) = read(&text) {
        let (minimum, recommended) = (&requirements.minimum, &requirements.recommended);
        assert_eq!(recommended.at_least(minimum), *recommended);
        assert!(minimum.boot <= minimum.memory);
        // Its one way of being written: the text it was read from.
        assert_eq!(requirements.lines(), text);
        assert_eq!(read(&requirements.lines()), Ok(requirements));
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
        eprintln!("read_requirements: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
