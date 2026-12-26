// SPDX-License-Identifier: Apache-2.0

//! The entries a version keeps its workloads' data in, as the writer reads
//! them from the image (decision 0097 as amended 2026-12-25, roadmap M5.87;
//! §7: every parser boundary). Whatever the bytes are, the reader refuses
//! them, naming the line, or reads each entry once, in order -- never a
//! crash -- and what it read, written out again, reads back the same.

use atomos_brake::kept::Kept;

/// One run: read the entries, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match Kept::read(text) {
        Ok(kept) => {
            let entries: Vec<_> = kept.entries().collect();
            assert!(entries.windows(2).all(|pair| pair[0] < pair[1]));
            assert_eq!(kept.removed_by(&kept).count(), 0);
            let again = Kept::read(&kept.text());
            assert!(again.is_ok_and(|again| again == kept));
        }
        Err(refused) => assert!(refused.number >= 1),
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
        eprintln!("read_brake_kept: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
