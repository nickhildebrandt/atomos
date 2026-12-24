// SPDX-License-Identifier: Apache-2.0

//! The settings file: written by the installer on the target machine, read at
//! every boot and by the tools that check it (§7: every parser boundary).
//!
//! The oracle is the round trip through the writer: whatever the reader takes
//! is written by `Settings::written` as a file the reader takes again as the
//! same settings, and that file written once more is the same bytes -- the
//! writer is idempotent over everything the reader accepts (R19-12).

use atomos_settings::Settings;

/// One run: read the file; where it reads, write it and read it again.
fn exercise(data: &[u8]) {
    let Ok(written) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(read) = Settings::read(written) else {
        return;
    };
    let again = read.written();
    match Settings::read(&again) {
        Ok(reread) => {
            assert_eq!(reread, read, "read back otherwise:\n{again}");
            assert_eq!(reread.written(), again, "written otherwise the second time");
        }
        Err(error) => panic!("the writer's own file is refused: {error}\n{again}"),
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
        eprintln!("read_settings: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
