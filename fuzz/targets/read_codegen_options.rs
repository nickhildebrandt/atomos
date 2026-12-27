// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-CI-6094. Technique: property. Oracle: invariant.
//!
//! What the pinned `rustc` says of itself, as the `package` stage's job of
//! the programs a release ships asks it which protections it can emit
//! (`atomos_ci::hardening::offered`): the input's first line as `rustc
//! --version` says it, the rest as `rustc -C help`. Whatever the bytes, a
//! version read is a word of the first line that begins with a number, at
//! least one option is read, and every option read is a name of lowercase
//! letters, digits and hyphens that a line of the help gives after its
//! `-C`. The help is read once more after a version that is one, so that
//! its options are exercised whatever the first line is.

use atomos_ci::hardening::offered::read;

/// One run: the input as rustc's two answers.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let (first, help) = text.split_once('\n').unwrap_or((&text, ""));
    for first in [first, "rustc 1.101.0 (0 2026-12-22)"] {
        let Ok(toolchain) = read(first, help) else {
            continue;
        };
        assert!(
            first
                .split_whitespace()
                .any(|word| word == toolchain.version)
        );
        assert!(
            toolchain
                .version
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_digit())
        );
        assert!(!toolchain.options.is_empty());
        options_said(help, &toolchain.options);
    }
}

/// Every option of `options` a name `help` gives after a `-C`.
fn options_said(help: &str, options: &[String]) {
    for option in options {
        assert!(!option.is_empty());
        assert!(
            option
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        );
        assert!(
            help.lines()
                .filter_map(|line| line.trim_start().strip_prefix("-C "))
                .any(|rest| rest.trim_start().starts_with(option))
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
        eprintln!("read_codegen_options: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
