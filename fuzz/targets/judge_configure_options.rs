// SPDX-License-Identifier: Apache-2.0

//! Verifies: 0300, D-20261224-0025.
//!
//! The options a `configure` script takes, read from its own text by
//! `atomos_recipe::options` before a script that refuses no unknown option
//! runs (brief recipekinds, item 1: "read from the script, never by
//! trying"; CONTRIBUTING.md 7: every parser boundary). The input's first
//! line is the options asked, apart by spaces; the rest is the script.
//! What is checked, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read without a
//!   panic, and the same each time;
//! - what is refused is the options asked that the script does not take,
//!   in their order, each one asked;
//! - a script that says, of every option asked, autoconf's comment for
//!   an `--enable-` or a `--with-` and its parser's pattern for any other,
//!   on one line or continued on the next by `\`, takes them all.
//!
//! Its seed is ncurses 6.6's `configure`, with the options its recipe
//! asks.

use std::fmt::Write as _;

use atomos_recipe::options::{Untaken, taken};

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let (first, script) = text.split_once('\n').unwrap_or((&text, ""));
    let asked: Vec<String> = first
        .split(' ')
        .filter(|option| !option.is_empty())
        .map(str::to_owned)
        .collect();
    let read = taken(script, &asked);
    assert_eq!(read, taken(script, &asked), "the same each time");
    if let Err(Untaken(untaken)) = &read {
        let mut rest = asked.iter();
        assert!(
            untaken
                .iter()
                .all(|option| rest.any(|asked| asked == option)),
            "the untaken are options asked, in their order"
        );
    }
    // An empty line first, which ends a last line of the script that a
    // `\` continues.
    let mut said = format!("{script}\n");
    for (at, option) in asked.iter().enumerate() {
        if option.starts_with("--enable-") || option.starts_with("--with-") {
            let _ = write!(said, "\n# Check whether {option} was given.\n");
        } else if at % 2 == 0 {
            let _ = write!(said, "\n  {option}=*)\n");
        } else {
            let _ = write!(said, "\n  -a=* | {option}=* \\\n  | --a=*)\n");
        }
    }
    let plain = asked.iter().all(|option| {
        !option.contains(['\n', '\r', '|', ')', '\\']) && option.trim() == option.as_str()
    });
    if plain {
        assert_eq!(taken(&said, &asked), Ok(()), "said, so taken");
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
        eprintln!("judge_configure_options: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
