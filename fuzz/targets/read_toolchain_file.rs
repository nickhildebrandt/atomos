// SPDX-License-Identifier: Apache-2.0

//! The workspace's `rust-toolchain.toml`, as the one reader of the pin
//! reads it -- for the CI's deps stage, which holds the index's to it
//! before any job starts a program rustup chooses by it, and for the build
//! of the image programs, which fetches the release it names (§7: every
//! parser boundary).
//!
//! The reader answers or refuses, never panics, and stops. What it answers
//! is a release by its whole version, and only for a text every line of
//! which is a comment, an empty line, the one table or one of its four
//! settings: no `path`, no other name of a toolchain, no key beside them.
//! A seed is the workspace's own file.
//!
//! Checksums: none.

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(release) = atomos_toolchain_file::read(text) else {
        return;
    };
    assert!(
        atomos_toolchain_file::is_release(&release),
        "a release that is no whole version"
    );
    for line in text.lines() {
        assert!(
            line.is_empty()
                || line.starts_with('#')
                || line == "[toolchain]"
                || ["channel = ", "components = ", "targets = ", "profile = "]
                    .iter()
                    .any(|key| line.starts_with(key)),
            "a line read that is none the reader knows: {line:?}"
        );
    }
    assert_eq!(
        text.lines()
            .filter_map(|line| line.strip_prefix("channel = \""))
            .collect::<Vec<_>>(),
        [format!("{release}\"").as_str()],
        "a release other than the one channel names"
    );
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
        eprintln!("read_toolchain_file: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
