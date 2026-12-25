// SPDX-License-Identifier: Apache-2.0

//! What `go tool nm` prints of a program a Go build made, as
//! `atomos_recipe::symbols` reads it (brief k3srecipe): a file a Go
//! recipe's build captures for each program, to which the plan holds every
//! string the link sets (CONTRIBUTING.md 7: every parser boundary). What is
//! checked, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - every data symbol read is the name of a line of the text, after its
//!   kind, `D` or `d`;
//! - a table ending in a line's end, read once more with its lines twice,
//!   holds the same symbols.
//!
//! Its seed is a two-variable program's, built with the Go that Go's chain,
//! built by hand on a build VM, made; a test holds it equal to the fixture.

use atomos_recipe::symbols::read;

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let first = read(&text);
    assert_eq!(first, read(&text), "read, or refused, the same each time");
    let Ok(symbols) = first else {
        return;
    };
    for name in &symbols.data {
        assert!(
            text.lines().any(|line| line
                .strip_suffix(name.as_str())
                .is_some_and(|start| start.ends_with(" D ") || start.ends_with(" d "))),
            "a data symbol is a line's name, after its kind"
        );
    }
    // A table ending in a line's end, said twice: the same symbols. (A
    // last line without one keeps a carriage return `lines` takes off
    // where a line's end follows it.)
    let mut once = text.to_string();
    if !once.is_empty() && !once.ends_with('\n') {
        once.push('\n');
    }
    if let Ok(symbols) = read(&once) {
        assert_eq!(
            read(&once.repeat(2)).map(|read| read.data),
            Ok(symbols.data),
            "a table's lines said twice hold the same symbols"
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
        eprintln!("read_go_symbols: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
