// SPDX-License-Identifier: Apache-2.0

//! atomos-testd's starts a QEMU test of this crate holds: each read as the
//! daemon's own words and held to this crate's golden, which the daemon's
//! own tests read by its tree (REQ-ARG-17) -- this crate links no
//! program's library (C-DEPS-3).

/// atomos-testd's own words of `words` -- the daemon's path, then its own,
/// as a unit, a script or a test's argv starts it. A test's: it fails
/// where the first word is not the daemon's path.
pub(crate) fn testd_words(words: &[impl AsRef<str>]) -> Vec<String> {
    let (first, own) = words
        .split_first()
        .expect("the daemon's path and its words");
    assert_eq!(
        first.as_ref(),
        atomos_config::expectations::reading::TESTD,
        "the daemon's path"
    );
    own.iter().map(|word| word.as_ref().to_owned()).collect()
}

/// `starts`, atomos-testd's own words of each, held to this crate's golden
/// of `place` for the daemon's own tests to read by its tree (REQ-ARG-17,
/// `atomos_testkit_programs::command_line::held_starts`): this crate links no
/// program's library (C-DEPS-3).
pub(crate) fn held_by_testd(place: &str, starts: &[Vec<String>]) {
    atomos_testkit_programs::command_line::held_starts(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        atomos_programs::TESTD.name,
        place,
        starts,
    );
}
