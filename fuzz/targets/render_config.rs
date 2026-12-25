// SPDX-License-Identifier: Apache-2.0

//! The configuration before it is a configuration: the `variables` block read
//! out of text that is not YAML yet, the values rendered into it, and what
//! comes out parsed (§7: every parser boundary; §14b).
//!
//! `check_machine` starts where this ends, with the machine's file's parser,
//! `project::machine`. Between the two is a textual slice of the block, a
//! template engine and a renderer -- three places a strange input could go
//! wrong before the parser sees anything.
//!
//! Only literal values are resolved. A `file:` or a `command:` is the build
//! machine's to read and run, and a fuzzer that ran the commands its inputs
//! named would be running whatever it made up.
//!
//! Checksums: none.

use atomos_config::schema::variables::From;

/// One run: the block, then the values, then the text they render.
fn exercise(data: &[u8]) {
    let Ok(source) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(block) = atomos_config::schema::variables::block_of("fuzz.yaml", source) else {
        return;
    };
    let literal = |variable: &atomos_yaml::Spanned<_>| {
        matches!(
            atomos_config::schema::variables::Variable::from(&variable.value),
            Some(From::Literal(_))
        )
    };
    if !block.values().all(literal) {
        return;
    }
    let Ok(resolved) = atomos_engine::variables::resolve(
        "fuzz.yaml",
        &block,
        std::path::Path::new("/nonexistent"),
    ) else {
        return;
    };
    let Ok(rendered) = atomos_engine::variables::rendered("fuzz.yaml", source, &resolved) else {
        return;
    };
    let _ = atomos_config::project::machine("fuzz.atomos.yaml", &rendered);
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
        eprintln!("render_config: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
