// SPDX-License-Identifier: Apache-2.0

//! Verifies: R21.8. Technique: fuzz. Oracle: invariant.
//! A person's store of the search's ranking from use, as
//! atomos-matching reads its file (roadmap M22.49; §7: every parser
//! boundary). Any text is read as the store or refused whole, never a
//! panic; what is read is written and read back the same; a choice made
//! on it keeps the store within its bounds, its file no longer than the
//! format allows; and every latch it holds ranks a match without a
//! panic.

/// One run: the bytes as the file's text.
fn exercise(data: &[u8]) {
    use atomos_matching::usage::{self, Item, LONGEST_FILE};
    use atomos_matching::{Candidate, Pattern};
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(mut store) = usage::read(text) else {
        return;
    };
    let written = store.written();
    assert_eq!(usage::read(&written).as_ref(), Ok(&store));
    // Every text a line names, typed and chosen again.
    let item: Item = "fuzzed".parse().expect("an identifier");
    let now = 1_798_000_000;
    for line in text.lines() {
        let typed = line.rsplit('\t').next().unwrap_or(line);
        if let Some(pattern) = Pattern::new(typed) {
            let candidate = Candidate::new(line);
            if let Some(found) = pattern.fuzzy(&candidate) {
                let shown = store.ranking(&pattern, now).relevance(&item, &found);
                store.chosen(&pattern, &item, &shown, now);
            }
        }
    }
    let written = store.written();
    assert!(written.len() <= LONGEST_FILE);
    assert_eq!(usage::read(&written).as_ref(), Ok(&store));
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
        eprintln!("read_search_usage: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
