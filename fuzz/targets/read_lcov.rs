// SPDX-License-Identifier: Apache-2.0

//! LCOV's tracefile as `atomos-code-coverage` reads it: the coverage a
//! person's software leaves in a test machine -- coverage.py's for Python
//! -- which the coverage run of `atomos test` reads (decision 0277 §9,
//! roadmap M3.155; §7: every parser boundary). Whatever the file holds --
//! records out of their section, line numbers of 0, function indices given
//! twice or never, counts past 2^64 -- the reading ends in a coverage or a
//! refusal, never in a panic; and a coverage read writes as a tracefile that
//! reads back as itself. Its seeds are what coverage.py 7.6 wrote of a small
//! service, every record of geninfo(1)'s grammar once, and a file cut short.

/// One run: the input read as a tracefile.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match atomos_code_coverage::lcov::read(text) {
        Ok(coverage) => {
            let written = atomos_code_coverage::lcov::tracefile(&coverage)
                .expect("what was read is writable");
            let again = atomos_code_coverage::lcov::read(&written).expect("written reads back");
            assert_eq!(again, coverage);
        }
        Err(error) => {
            let _ = error.to_string();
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
        eprintln!("read_lcov: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
