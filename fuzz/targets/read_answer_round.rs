// SPDX-License-Identifier: Apache-2.0

//! What a test daemon's console said, read as its last round held to its
//! summary (`docs/boot/testd.md`, "What it says"), as `atomos test` and the
//! acceptance tests count a round's lines against the summary that ends it
//! (§7: every parser boundary): a summary of four counts, the round's
//! answers each counted once, and how many of them the console lost -- or
//! no round, never a panic. A round's lines never lose more than its summary
//! counts, a whole round loses none, and a summary written back reads as
//! itself. And the same bytes as a daemon's line says them, a part at a
//! time, read for a round said again (`said`): one taken is the round asked
//! for, whole, and what it says of itself read again.

use std::io::{Read, Write};

use atomos_test_world::round::{Summary, again, last};

/// A daemon's line that says `0` a few bytes at a time and takes whatever it
/// is told.
struct Line<'a>(&'a [u8]);

impl Read for Line<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.0.len().min(buffer.len()).min(7);
        let (part, rest) = self.0.split_at(count);
        buffer[..count].copy_from_slice(part);
        self.0 = rest;
        Ok(count)
    }
}

impl Write for Line<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// One run: the bytes read as a console, its last round tallied, and the
/// tally's summary written back and read again; then read as a daemon's
/// line saying a round again.
fn exercise(data: &[u8]) {
    let said = String::from_utf8_lossy(data);
    if let Some(tally) = last(&said) {
        assert!(tally.lost() <= tally.summary.lines(), "{tally}");
        assert!(!tally.whole() || tally.lost() == 0, "{tally}");
        assert_eq!(Summary::read(&tally.summary.written()), Some(tally.summary));
    }
    let round = 1 + data.len() % 3;
    if let Ok(replay) = again(&mut Line(data), round) {
        assert_eq!(replay.tally.round, round);
        assert!(replay.tally.whole(), "{}", replay.tally);
        assert_eq!(last(&replay.said), Some(replay.tally));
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
        eprintln!("read_answer_round: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
