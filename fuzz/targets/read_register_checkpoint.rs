// SPDX-License-Identifier: Apache-2.0

//! The admission register's checkpoint as a relying party reads one that
//! anybody brings it (decision 0379, §7: every parser boundary): a C2SP
//! signed note whose text is a checkpoint of a project's register.
//! Whatever the bytes are, the reader refuses them or reads them -- never
//! a crash -- and what it read, written again, is the very text it was read
//! from, the origin naming the project it read.

use atomos_register::checkpoint;

/// One run: read the input as a register's checkpoint.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(read) = checkpoint::read(text) {
        assert_eq!(read.note.write(), text);
        assert_eq!(read.checkpoint.text(), read.note.text);
        assert_eq!(read.checkpoint.origin, checkpoint::origin(&read.project));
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
        eprintln!("read_register_checkpoint: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
