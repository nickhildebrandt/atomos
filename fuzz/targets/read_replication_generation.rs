// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-REPLICATION-11. Technique: property. Oracle: invariant.
//! A replicated volume's generation as a dataset's property and a copy's
//! list carry it (decision 0127, §7: every parser boundary). Whatever the
//! bytes are, the reader refuses them or reads a generation whose written
//! form is exactly the input -- never a crash -- and whose takeover, where
//! there is one, is later and of the same site.

use atomos_replication::generation::{self, MOST_IN_SITE};

/// One run: read the generation, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(read) = generation::read(text) {
        assert_eq!(read.to_string(), text);
        assert!(read.in_site <= MOST_IN_SITE);
        if let Some(next) = read.taken_over() {
            assert!(next > read && next.site == read.site);
        }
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
        eprintln!("read_replication_generation: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
