// SPDX-License-Identifier: Apache-2.0

//! The record a build writes beside its image (§13), as atomos reads it
//! back (§7: every parser boundary): `atomos build --from-record` takes it
//! as the lock list of a build to make again (Q-328), the inputs read only
//! from a record of this atomos, of a known commit, whose release files make
//! the archive's state it names; and `atomos install --image` reads whose
//! build it is and the files it names. Whoever hands an image over hands
//! its record with it.
//!
//! Every reader answers or refuses, never panics, and the readers of one
//! record agree: a record the strict reader takes, by an atomos of the
//! seeds' commit or of a tree that was not that commit, the lenient reader
//! of the build before takes as the same record; and where both the
//! build's reader and the installer's take it, they say it is the build of
//! one configuration. Its seeds are a record of a build that installed
//! packages and wrote two files, one that installed nothing, one by another
//! atomos, one by a tree that was not its commit, and one whose release
//! files do not make its state.

use atomos_engine::manifest::Finished;
use atomos_engine::recorded::Recorded;

/// The commit of the atomos the seeds' records were written by.
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let earlier = Recorded::earlier(text);
    let mut recorded = None;
    let dirty = format!("{COMMIT}-dirty");
    for commit in [COMMIT, dirty.as_str()] {
        if let Ok(read) = Recorded::read(text, Some(commit)) {
            assert_eq!(
                Some(&read),
                earlier.as_ref(),
                "a record the build's reader takes that the build before reads otherwise"
            );
            recorded = Some(read);
        }
    }
    if let Ok(finished) = Finished::read(text)
        && let Some(recorded) = recorded
    {
        assert_eq!(
            recorded.configuration, finished.configuration,
            "one record read as the builds of two configurations"
        );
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
        eprintln!("read_build_record: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
