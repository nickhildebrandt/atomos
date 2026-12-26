// SPDX-License-Identifier: Apache-2.0

//! A file of a crate's source, as `atomos-epoch` reads what it reaches for
//! every cache epoch of the workspace (§13, decision 0159; CONTRIBUTING.md 7:
//! every parser boundary -- the workspace's own source, which every change
//! rewrites). The first byte is how deep the file is below its crate's root,
//! modulo four; the rest is its text, read as UTF-8 with what is not
//! replaced. What is checked, and nothing more:
//!
//! - any text is read without a panic, and the same each time;
//! - every name it reaches, completes or leads a path with is the text's own
//!   (or `self`, a group's own module): nothing is made up;
//! - a line comment after the text changes nothing it reaches -- a comment
//!   decides no path, whatever the text ends inside;
//! - only the root, at depth 0, has inline modules of its own.

use atomos_epoch::reach::read;

/// The comment put after the text.
const COMMENT: &str = "\n// crate::appended::{after, all} include_str!(appended)";

/// One run.
fn exercise(data: &[u8]) {
    let Some((&depth, text)) = data.split_first() else {
        return;
    };
    let depth = usize::from(depth % 4);
    let text = String::from_utf8_lossy(text);
    let reached = read(&text, depth, Some("ID"));
    assert_eq!(
        read(&text, depth, Some("ID")),
        reached,
        "read twice, the same"
    );
    for name in reached
        .top
        .iter()
        .chain(&reached.completes)
        .chain(&reached.leading)
    {
        assert!(
            name == "self" || text.contains(name.as_str()),
            "{name} is not of the text"
        );
    }
    assert!(
        depth == 0 || reached.inline.is_empty(),
        "{:?}",
        reached.inline
    );
    let commented = format!("{text}{COMMENT}");
    assert_eq!(
        read(&commented, depth, Some("ID")),
        reached,
        "a comment after the text changed what it reaches"
    );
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
        eprintln!("read_rust_reach: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
