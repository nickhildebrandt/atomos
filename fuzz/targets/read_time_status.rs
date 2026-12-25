// SPDX-License-Identifier: Apache-2.0

//! The time service's status record as `atomos-time status` reads it
//! (decision 0207), from the file the synchronising process writes.
//!
//! Checksums: none.

/// One run: the bytes as the input.
fn exercise(data: &[u8]) {
    use atomos_time_record::Status;
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(status) = Status::read(text) {
        assert_eq!(Status::read(&status.written()), Ok(status));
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
        eprintln!("read_time_status: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
