// SPDX-License-Identifier: Apache-2.0

//! What an image declares its installation lays out
//! (`/usr/lib/atomos/installation`), read by atomos Setup's install program
//! before it lays out any disk (roadmap M8.29): the image's own file,
//! verified with its system, but a reader holds to any input all the same
//! (§7). Whatever the bytes, the reading ends in what it declares or a
//! refusal naming a line of the text -- never a panic -- and what is read
//! is written back as the very text, which reads as the same declaration.

use atomos_installer::declared;

/// One run: the text read, and what it read written back.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match declared::read(text) {
        Ok(read) => {
            let written = read.written();
            assert_eq!(written, text, "the one way to write what was read");
            assert_eq!(declared::read(&written).as_ref(), Ok(&read));
        }
        Err(refused) => {
            assert!(refused.line >= 1);
            assert!(refused.line <= text.split('\n').count().max(1));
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
        eprintln!("read_installation: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
